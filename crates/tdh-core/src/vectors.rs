//! Run conformance examples from `vectors/tdh` and `vectors/tdh-v15`.
//!
//! The reader accepts the following fields.
//!
//! * `params`: §10 registry overrides by name. `cycle`: `{block, timestamp}`
//!   are `B` and `T`.
//! * `transfers`: decoded §3.2 tuples; `contract` is `memes`, `gradients` or
//!   `nextgen`. `consolidation_events`: decoded §6.1 events (`use_case`, if
//!   absent, is the registry's `consolidation_use_case`; `timestamp`, if
//!   absent, leaves the registration without a time, before activation);
//!   `from` is `w1`, `to` is `w2`, `collection` is `memes`, `all` (the
//!   all-collections address) or an address. `raw_logs` with `timestamps`:
//!   `eth_getLogs` entries decoded by §3.2 and §6.1; one marked `removed` is
//!   not an input. `claim_max`: Meme id to
//!   `totalMax` at `B` (a `uint32`, as Manifold's `Claim` holds it); absent
//!   ids have no claim. `consolidation`: the cycle's consolidation source
//!   (§6.0), `{"through": F}` or `{"membership": [[wallet, ...], ...]}`;
//!   absent, the events up to `B`.
//! * `expected`: `H`, `edition`, `rates` (`contract#id` to cents; `null` is
//!   no rate), `identities` and `wallets` (a subset of records; `boost_c` is
//!   beta, `tokens` per-token values), `totals`, `absent` (no record),
//!   `clusters` (the set of §6.3 clusters, singletons included, or §6.6's),
//!   `unclustered` (in no cluster) and `rule_version` (`tdh-v1.5` for any
//!   source but the events up to `B`). `expected_invalid`: the input has no
//!   result.
//! * `arithmetic`, `logs` with `timestamps`, `expected_transfers`,
//!   `expected_events` and `malformed_logs`, `cutoff`, `cutoff_invalid`,
//!   `days` and `registry_hashes`: unit checks of §8, §3.2, §6.1, §4 and
//!   §10.
//! * `legacy_expected` and `effective_time_variant` describe alternative
//!   calculations. The runner skips those two fields.
//! * Each input has a type. The registry defines the types for `params`.
//!   The reader takes block numbers, indexes and timestamps as
//!   `uint64`, `token`, `amount` and `use_case` as `uint256`, `claim_max`
//!   values as `uint32`, `removed` as a boolean. Integers are JSON integers
//!   in canonical form (no fraction, no exponent, no `-0`, a sign only on a
//!   negative `int64`; a token id written as a string is not one), and a
//!   map key is the canonical decimal of its integer (no leading zero). A
//!   value outside its type makes the input malformed: it has no result,
//!   so an `expected_invalid` vector passes on it ([`ReadError::NoResult`]),
//!   and any other vector fails. A file that is not UTF-8, a text that is
//!   not JSON, a string with a lone or reversed surrogate escape, an object
//!   that names a member twice, a missing field, a container of the wrong
//!   kind, an unknown key or registry name, or a member the format does not
//!   name in the cycle, a transfer, a consolidation event or `consolidation`
//!   is an error of the vector ([`ReadError::Format`]).

use crate::arith;
use crate::bignum::U256;
use crate::consolidation::{kept_events, DelegationEvent, EventKind, Source};
use crate::cycle;
use crate::decode::{check_raw_or_decoded, decode_delegation_log, decode_logs, decode_transfer_log, DecodedLogs, Log};
use crate::json::{self, Value};
use crate::registry::{ParamError, Registry, ALL_COLLECTIONS};
use crate::scores::Record;
use crate::snapshot::{self, canonical_transfers, CycleInput, CycleOutput};
use crate::types::{hex, parse_hex, parse_quantity, parse_word, token_label, Address, Collection, Transfer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::{Path, PathBuf};

/// Result of one vector file.
#[derive(Debug, Default)]
pub struct Report {
    pub name: String,
    pub checks: usize,
    pub failures: Vec<String>,
    pub notes: Vec<String>,
    pub dump: Vec<String>,
}

impl Report {
    fn eq<T: PartialEq + Debug>(&mut self, what: &str, got: T, want: T) {
        self.checks += 1;
        if got != want {
            self.failures.push(format!("{}: got {:?}, expected {:?}", what, got, want));
        }
    }

    fn fail(&mut self, msg: String) {
        self.checks += 1;
        self.failures.push(msg);
    }

    pub fn passed(&self) -> bool {
        self.failures.is_empty() && self.checks > 0
    }
}

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    v.get(k).ok_or_else(|| format!("missing field {:?}", k))
}

fn u64_at(v: &Value, k: &str) -> Result<u64, String> {
    get(v, k)?.as_u64().ok_or_else(|| format!("field {:?} is not a u64 integer", k))
}

fn u128_at(v: &Value, k: &str) -> Result<u128, String> {
    get(v, k)?.as_u128().ok_or_else(|| format!("field {:?} is not an integer", k))
}

fn str_at<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    get(v, k)?.as_str().ok_or_else(|| format!("field {:?} is not a string", k))
}

fn obj<'a>(v: &'a Value, what: &str) -> Result<&'a [(String, Value)], String> {
    v.as_object().ok_or_else(|| format!("{} is not an object", what))
}

fn arr<'a>(v: &'a Value, what: &str) -> Result<&'a [Value], String> {
    v.as_array().ok_or_else(|| format!("{} is not an array", what))
}

/// Why the runner could not read a scenario's input.
#[derive(Clone, Debug)]
enum ReadError {
    /// The vector is not in the format: a missing field, an unknown key, an
    /// unknown registry name or a container of the wrong kind. The vector
    /// fails, whatever it expects.
    Format(String),
    /// The input has no result: a value outside its type, so the input is
    /// malformed (P26 §3.1, §3.2, §10: a registry value outside its field's
    /// type, a block number, index or timestamp of `2^64` or more, `removed`
    /// other than a boolean), or a raw log, header or position that §3.1,
    /// §3.2, §4.2 or §6.1 refuses. An `expected_invalid` vector passes on it.
    NoResult(String),
}

impl From<String> for ReadError {
    fn from(s: String) -> Self {
        ReadError::Format(s)
    }
}

impl From<&str> for ReadError {
    fn from(s: &str) -> Self {
        ReadError::Format(s.to_string())
    }
}

impl From<ReadError> for String {
    fn from(e: ReadError) -> String {
        match e {
            ReadError::Format(s) => s,
            ReadError::NoResult(s) => format!("input has no result: {}", s),
        }
    }
}

/// A value outside its type: the input is malformed.
fn malformed(what: String) -> ReadError {
    ReadError::NoResult(format!("malformed input: {}", what))
}

fn show(v: Option<&Value>) -> String {
    match v {
        Some(Value::Number(n)) => n.clone(),
        Some(Value::Str(s)) => format!("{:?}", s),
        Some(other) => format!("{:?}", other),
        None => "(absent)".into(),
    }
}

// Typed readers of input values: a missing field is a format error, and a
// value outside its type is malformed.

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, ReadError> {
    v.get(k).ok_or_else(|| ReadError::Format(format!("missing field {:?}", k)))
}

/// A `uint64`: block numbers, indexes and timestamps (P28 §2.3).
fn in_u64(v: &Value, k: &str) -> Result<u64, ReadError> {
    let x = field(v, k)?;
    x.as_u64().ok_or_else(|| malformed(format!("{} {} is not a uint64", k, show(Some(x)))))
}

fn in_str<'a>(v: &'a Value, k: &str) -> Result<&'a str, ReadError> {
    let x = field(v, k)?;
    x.as_str().ok_or_else(|| malformed(format!("{} {} is not a string", k, show(Some(x)))))
}

fn in_address(v: &Value, k: &str) -> Result<Address, ReadError> {
    Address::parse(in_str(v, k)?).map_err(|e| malformed(format!("{}: {}", k, e)))
}

fn in_word(v: &Value, k: &str) -> Result<[u8; 32], ReadError> {
    parse_word(in_str(v, k)?).map_err(|e| malformed(format!("{}: {}", k, e)))
}

/// A JSON-RPC quantity below `2^64`.
fn in_quantity(v: &Value, k: &str) -> Result<u64, ReadError> {
    parse_quantity(in_str(v, k)?).map_err(|e| malformed(format!("{}: {}", k, e)))
}

/// Whether a JSON object key is the canonical decimal of an integer: ASCII
/// digits, no sign, and no leading zero unless it is `0` itself. Two keys
/// can then never name one integer (`"1001"` and `"01001"`).
fn canonical_decimal(k: &str) -> bool {
    !k.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) && (k == "0" || !k.starts_with('0'))
}

/// A JSON object key naming a block number: its canonical decimal, below
/// `2^64`.
fn block_key(k: &str) -> Result<u64, ReadError> {
    if !canonical_decimal(k) {
        return Err(malformed(format!("block number {:?} is not the canonical decimal of an integer", k)));
    }
    k.parse().map_err(|_| malformed(format!("block number {} is not a uint64", k)))
}

/// A JSON object key naming a token id: its canonical decimal, below
/// `2^256`.
fn token_key(k: &str) -> Result<U256, ReadError> {
    if !canonical_decimal(k) {
        return Err(malformed(format!("token id {:?} is not the canonical decimal of an integer", k)));
    }
    U256::from_dec_str(k).ok_or_else(|| malformed(format!("token id {} is not a uint256", k)))
}

/// A `uint256` (a token id, an amount): a JSON integer below `2^256`. A
/// decimal string is not a JSON integer.
fn u256_value(v: &Value, what: &str) -> Result<U256, ReadError> {
    v.as_u256().ok_or_else(|| malformed(format!("{} {} is not a uint256", what, show(Some(v)))))
}

fn collection_of(s: &str, reg: &Registry) -> Result<Collection, String> {
    if let Some(c) = Collection::from_name(s) {
        return Ok(c);
    }
    reg.collection_at(&Address::parse(s)?).ok_or_else(|| format!("{:?} is not an eligible contract", s))
}

/// The registry of a vector: `tdh-v1.4` with its `params` (P26 §10). A value
/// outside its field's type makes the input malformed.
fn registry_of(params: Option<&Value>) -> Result<Registry, ReadError> {
    let mut reg = Registry::v1_0();
    if let Some(p) = params {
        reg.apply_params(p).map_err(|e| match e {
            ParamError::Unknown(s) => ReadError::Format(s),
            ParamError::Malformed(s) => malformed(s),
        })?;
    }
    Ok(reg)
}

/// A decoded transfer, every field at its type: `amount` is a `uint256`, as
/// the events carry it (P26 §3.2). A transfer after `B` is not an input
/// (§3.1): once its types are checked it is dropped (`None`), so an amount
/// of `2^64` or more there has no effect (vector 76). In a block `<= B` such
/// an amount makes the input invalid (§3.2).
fn parse_transfer(v: &Value, reg: &Registry, cutoff_block: u64) -> Result<Option<Transfer>, ReadError> {
    let amount = u256_value(field(v, "amount")?, "amount")?;
    let t = Transfer {
        block: in_u64(v, "block")?,
        tx_index: in_u64(v, "tx_index")?,
        log_index: in_u64(v, "log_index")?,
        batch_pos: in_u64(v, "batch_pos")?,
        timestamp: in_u64(v, "timestamp")?,
        tx_hash: in_word(v, "tx")?,
        collection: collection_of(in_str(v, "contract")?, reg)?,
        token: u256_value(field(v, "token")?, "token id")?,
        from: in_address(v, "from")?,
        to: in_address(v, "to")?,
        amount: 0,
    };
    if t.block > cutoff_block {
        return Ok(None);
    }
    match amount.to_u128().filter(|&a| a < 1 << 64) {
        Some(a) => Ok(Some(Transfer { amount: a, ..t })),
        None => Err(ReadError::NoResult(format!(
            "input invalid: amount {} in block {} <= B is 2^64 or more (tx 0x{}, P26 §3.2)",
            amount,
            t.block,
            hex(&t.tx_hash)
        ))),
    }
}

fn parse_event(v: &Value, reg: &Registry) -> Result<DelegationEvent, ReadError> {
    let kind = match in_str(v, "kind")? {
        "REGISTER" => EventKind::Register,
        "REVOKE" => EventKind::Revoke,
        other => return Err(ReadError::Format(format!("unknown consolidation event kind {:?}", other))),
    };
    let collection = match in_str(v, "collection")? {
        "memes" => reg.memes,
        "all" => ALL_COLLECTIONS,
        other => Address::parse(other).map_err(|e| malformed(format!("collection: {}", e)))?,
    };
    // An event without `use_case` takes the registry's default.
    // Read both values as full 256-bit unsigned integers.
    let use_case = match v.get("use_case") {
        Some(u) => u.as_u256().ok_or_else(|| malformed(format!("use_case {} is not a uint256", show(Some(u)))))?,
        None => reg.consolidation_use_case,
    };
    // A missing block time cannot meet the date requirement for a fourth wallet.
    let timestamp = match v.get("timestamp") {
        Some(_) => Some(in_u64(v, "timestamp")?),
        None => None,
    };
    Ok(DelegationEvent {
        position: (in_u64(v, "block")?, in_u64(v, "tx_index")?, in_u64(v, "log_index")?),
        kind,
        w1: in_address(v, "from")?,
        w2: in_address(v, "to")?,
        collection,
        use_case,
        timestamp,
    })
}

/// An `eth_getLogs` entry, every field at its JSON-RPC type: quantities
/// below `2^64`, a 20-byte address, 32-byte topics and hash, hex data, and
/// `removed`, when present, a JSON boolean (P26 §3.1). Any other value makes
/// the input malformed, wherever the log is (vector 69).
fn parse_log(l: &Value) -> Result<Log, ReadError> {
    let topics = match field(l, "topics")? {
        Value::Array(ts) => ts,
        other => return Err(malformed(format!("topics {} is not a list", show(Some(other))))),
    };
    let topics = topics
        .iter()
        .map(|t| {
            t.as_str()
                .and_then(|s| parse_word(s).ok())
                .ok_or_else(|| malformed(format!("topic {} is not 32 bytes of hex", show(Some(t)))))
        })
        .collect::<Result<_, _>>()?;
    let removed = match l.get("removed") {
        Some(r) => r
            .as_bool()
            .ok_or_else(|| malformed(format!("removed {} is not a boolean (P26 §3.1)", show(Some(r)))))?,
        None => false,
    };
    Ok(Log {
        address: in_address(l, "address")?,
        topics,
        data: parse_hex(in_str(l, "data")?).map_err(|e| malformed(format!("data: {}", e)))?,
        block: in_quantity(l, "blockNumber")?,
        tx_index: in_quantity(l, "transactionIndex")?,
        log_index: in_quantity(l, "logIndex")?,
        tx_hash: in_word(l, "transactionHash")?,
        removed,
    })
}

/// The cycle's consolidation source (§6.0): the events up to `B` without
/// `consolidation`; `through`, a `uint64`, is `EventsThrough(F)`;
/// `membership`, lists of wallets, is `Membership`, whose order and overlap
/// §6.6 checks when the cycle is computed. A value outside its type makes
/// the input malformed; [`check_format`] has checked the shape.
fn consolidation_source(root: &Value) -> Result<Source, ReadError> {
    let Some(c) = root.get("consolidation") else { return Ok(Source::Events) };
    if c.get("through").is_some() {
        return Ok(Source::EventsThrough(in_u64(c, "through")?));
    }
    let mut identities = Vec::new();
    for id in arr(field(c, "membership")?, "membership")? {
        let wallets = arr(id, "an identity of membership")?
            .iter()
            .map(|w| -> Result<Address, ReadError> {
                let s = w.as_str().ok_or_else(|| malformed(format!("membership wallet {} is not a string", show(Some(w)))))?;
                Address::parse(s).map_err(|e| malformed(format!("membership wallet: {}", e)))
            })
            .collect::<Result<Vec<Address>, ReadError>>()?;
        identities.push(wallets);
    }
    Ok(Source::Membership(identities))
}

fn block_stamps(root: &Value) -> Result<BTreeMap<u64, u64>, ReadError> {
    let mut stamps: BTreeMap<u64, u64> = BTreeMap::new();
    for (b, ts) in obj(field(root, "timestamps")?, "timestamps")? {
        let n = block_key(b)?;
        let t = ts
            .as_u64()
            .ok_or_else(|| malformed(format!("block {}'s timestamp {} is not a uint64", b, show(Some(ts)))))?;
        stamps.insert(n, t);
    }
    Ok(stamps)
}

/// The cycle input of a scenario vector. `ReadError::NoResult` is an input
/// that has no result: a value outside its type, or a raw log or header
/// that §3.1, §3.2, §4.2 or §6.1 refuses (a malformed, duplicated or
/// misplaced log, a header out of order, a decoded item at a raw log's
/// position). Raw logs in blocks after `B`, or marked `removed`, are not
/// inputs and are not decoded, but their fields must have their types.
fn cycle_input(root: &Value, reg: &Registry) -> Result<CycleInput, ReadError> {
    let cyc = field(root, "cycle")?;
    let mut input = CycleInput {
        cutoff_block: in_u64(cyc, "block")?,
        cutoff_timestamp: in_u64(cyc, "timestamp")?,
        ..Default::default()
    };
    let mut raw = DecodedLogs::default();
    // `timestamps` has its types wherever it is: with raw logs, with an empty
    // list of them, or with none (vectors 78 and 79).
    let stamps = match root.get("timestamps") {
        Some(_) => Some(block_stamps(root)?),
        None => None,
    };
    if let Some(raw_logs) = root.get("raw_logs") {
        let logs = arr(raw_logs, "raw_logs")?.iter().map(parse_log).collect::<Result<Vec<_>, _>>()?;
        if !logs.is_empty() {
            let stamps = stamps.as_ref().ok_or("raw_logs without timestamps")?;
            raw = decode_logs(&logs, stamps, input.cutoff_block, input.cutoff_timestamp, reg)
                .map_err(ReadError::NoResult)?;
        }
    }
    let mut transfers = Vec::new();
    if let Some(ts) = root.get("transfers") {
        for t in arr(ts, "transfers")? {
            if let Some(t) = parse_transfer(t, reg, input.cutoff_block)? {
                transfers.push(t);
            }
        }
    }
    let mut events = Vec::new();
    if let Some(es) = root.get("consolidation_events") {
        for e in arr(es, "consolidation_events")? {
            events.push(parse_event(e, reg)?);
        }
    }
    // §3.1: a log is given raw or decoded, never both.
    check_raw_or_decoded(&raw, &transfers, &events, input.cutoff_block).map_err(ReadError::NoResult)?;
    input.transfers = raw.transfers;
    input.transfers.append(&mut transfers);
    input.delegation_events = raw.events;
    input.delegation_events.append(&mut events);
    input.ignored_logs = raw.ignored;
    // `totalMax` is a `uint32` in Manifold's `Claim` (P26 §5.2, P53 §11.3).
    if let Some(cm) = root.get("claim_max") {
        for (id, v) in obj(cm, "claim_max")? {
            let total_max =
                v.as_u32().ok_or_else(|| malformed(format!("claim_max of {} {} is not a uint32", id, show(Some(v)))))?;
            input.claim_total_max.insert(token_key(id)?, total_max.into());
        }
    }
    input.consolidation = consolidation_source(root)?;
    Ok(input)
}

fn record_fields(rep: &mut Report, label: &str, rec: Option<&Record>, want: &Value) -> Result<(), String> {
    let rec = match rec {
        Some(r) => r,
        None => {
            rep.fail(format!("{}: no record", label));
            return Ok(());
        }
    };
    for (field, v) in obj(want, label)? {
        if field == "tokens" {
            // Per-token values of the record (P26 §9).
            for (tk, fields) in obj(v, "tokens")? {
                let (c, id) = tk.split_once('#').ok_or("token key lacks '#'")?;
                let coll = Collection::from_name(c).ok_or("unknown collection in token key")?;
                let key = (coll, U256::from_dec_str(id).ok_or("bad token id in token key")?);
                for (f, x) in obj(fields, tk)? {
                    let want = x.as_u128().ok_or("token value is not an integer")?;
                    let tv = rec.tokens.get(&key);
                    let got = match f.as_str() {
                        "balance" => tv.map(|t| t.balance),
                        "raw" => tv.map(|t| t.raw),
                        "base" => tv.map(|t| t.base),
                        "final" => rec.token_finals.get(&key).copied(),
                        other => {
                            rep.fail(format!("{}: unknown token field {:?}", label, other));
                            continue;
                        }
                    };
                    rep.eq(&format!("{}.{}.{}", label, tk, f), got, Some(want));
                }
            }
            continue;
        }
        let want = v.as_u128().ok_or_else(|| format!("{}.{} is not an integer", label, field))?;
        let got = match field.as_str() {
            "balance" => rec.balance,
            "raw" => rec.raw,
            "base" => rec.base,
            "boost_c" => rec.beta,
            "final" => rec.final_tdh,
            "rate_e4" => rec.rate_e4,
            other => {
                rep.fail(format!("{}: unknown expected field {:?}", label, other));
                continue;
            }
        };
        rep.eq(&format!("{}.{}", label, field), got, want);
    }
    Ok(())
}

fn check_expected(rep: &mut Report, out: &CycleOutput, rule_version: &str, exp: &Value, reg: &Registry) -> Result<(), String> {
    for (k, v) in obj(exp, "expected")? {
        match k.as_str() {
            // §6.0, §10: the cycle's rule version, which its source sets
            "rule_version" => rep.eq("rule_version", rule_version, v.as_str().ok_or("rule_version is not a string")?),
            "H" => rep.eq("H", out.eligibility.h, v.as_u128().ok_or("H is not an integer")?),
            "edition" => {
                for (id, e) in obj(v, "edition")? {
                    let id_u = U256::from_dec_str(id).ok_or("edition key is not an id")?;
                    let got = out.eligibility.editions.get(&id_u).copied();
                    rep.eq(&format!("E[{}]", id), got, e.as_u128());
                }
            }
            "rates" => {
                for (label, r) in obj(v, "rates")? {
                    let (c, id) = label.split_once('#').ok_or("rate key lacks '#'")?;
                    let key = (collection_of(c, reg)?, U256::from_dec_str(id).ok_or("rate id is not an id")?);
                    let got = out.eligibility.rates.get(&key).copied();
                    rep.eq(&format!("rate {}", label), got, r.as_u128());
                }
            }
            "identities" => {
                for (key, want) in obj(v, "identities")? {
                    record_fields(rep, &format!("identity {}", key), out.identities.get(key), want)?;
                }
            }
            "wallets" => {
                for (w, want) in obj(v, "wallets")? {
                    let a = Address::parse(w)?;
                    record_fields(rep, &format!("wallet {}", w), out.wallets.get(&a), want)?;
                }
            }
            "totals" => {
                for (field, t) in obj(v, "totals")? {
                    let want = t.as_u128().ok_or("total is not an integer")?;
                    let got = match field.as_str() {
                        "final" => out.totals.final_tdh,
                        "final_excluding_sinks" => out.totals.final_excluding_sinks,
                        "base" => out.totals.base,
                        "raw" => out.totals.raw,
                        other => {
                            rep.fail(format!("unknown total {:?}", other));
                            continue;
                        }
                    };
                    rep.eq(&format!("totals.{}", field), got, want);
                }
            }
            "absent" => {
                // An identity key; a single address is also checked as a wallet.
                for w in arr(v, "absent")? {
                    let s = w.as_str().ok_or("absent entry is not a string")?;
                    let wallet = Address::parse(s).ok().map(|a| out.wallets.contains_key(&a)).unwrap_or(false);
                    let present = out.identities.contains_key(s) || wallet;
                    rep.eq(&format!("absent {}", s), present, false);
                }
            }
            "clusters" => {
                let mut want: BTreeSet<Vec<Address>> = BTreeSet::new();
                for c in arr(v, "clusters")? {
                    let mut ws = arr(c, "cluster")?
                        .iter()
                        .map(|w| Address::parse(w.as_str().ok_or("cluster wallet is not a string")?))
                        .collect::<Result<Vec<_>, _>>()?;
                    ws.sort();
                    want.insert(ws);
                }
                let got: BTreeSet<Vec<Address>> = out.clusters.clusters.iter().cloned().collect();
                rep.eq("clusters", got, want);
            }
            "unclustered" => {
                let all: BTreeSet<Address> = out.clusters.clusters.iter().flatten().copied().collect();
                for w in arr(v, "unclustered")? {
                    let a = Address::parse(w.as_str().ok_or("unclustered entry is not a string")?)?;
                    rep.eq(&format!("unclustered {}", a), all.contains(&a), false);
                }
            }
            other => rep.fail(format!("unknown expected key {:?}", other)),
        }
    }
    Ok(())
}

fn run_arithmetic(rep: &mut Report, a: &Value, reg: &Registry) -> Result<(), String> {
    for (section, cases) in obj(a, "arithmetic")? {
        for (i, c) in arr(cases, section)?.iter().enumerate() {
            let label = format!("{}[{}]", section, i);
            let want = u128_at(c, "expected")?;
            match section.as_str() {
                "rate_cents" => {
                    let n = u64_at(c, "n")?;
                    let d = u64_at(c, "d")?;
                    let min1 = c.get("minimum_one").and_then(|b| b.as_bool()).unwrap_or(false);
                    rep.eq(&format!("{} RATE({}, {})", label, n, d), arith::rate_cents(n, d, min1), want);
                }
                "base_tdh" => {
                    let r = u128_at(c, "rate_c")?;
                    let raw = u128_at(c, "raw")?;
                    rep.eq(&format!("{} BASE({}, {})", label, r, raw), arith::base(r, raw), want);
                }
                "final_tdh" => {
                    let b = u64_at(c, "base")?;
                    let beta = u64_at(c, "beta_c")?;
                    rep.eq(&format!("{} FINAL({}, {})", label, b, beta), arith::final_tdh(b, beta), want);
                    // The vectors also annotate the exact product and the
                    // exact-decimal half-up value; check those annotations.
                    let prod = b as u128 * beta as u128;
                    if let Some(hu) = c.get("half_up_would_give") {
                        let hu = hu.as_u128().ok_or("half_up_would_give is not an integer")?;
                        rep.eq(&format!("{} half-up annotation", label), (prod + 50) / 100, hu);
                    }
                    if let Some(ev) = c.get("exact_value") {
                        let ev = ev.as_str().ok_or("exact_value is not a string")?;
                        let exact = format!("{}.{}", prod / 100, prod % 100);
                        let exact = exact.trim_end_matches('0').trim_end_matches('.').to_string();
                        rep.eq(&format!("{} exact_value annotation", label), exact.as_str(), ev);
                    }
                }
                "additional_sets_u" => {
                    let sets = u128_at(c, "sets")?;
                    let add = arith::additional_sets_with(sets, reg.additional_set_first_u.into(), reg.additional_set_ratio_e4.into());
                    rep.eq(&format!("{} ADD({})", label, sets), add, want);
                }
                other => rep.fail(format!("unknown arithmetic section {:?}", other)),
            }
        }
    }
    Ok(())
}

fn run_logs(rep: &mut Report, root: &Value, reg: &Registry) -> Result<(), String> {
    let stamps = block_stamps(root)?;
    let mut transfers = Vec::new();
    let mut events = Vec::new();
    for l in arr(get(root, "logs")?, "logs")? {
        let log = parse_log(l)?;
        let ts = *stamps.get(&log.block).ok_or_else(|| format!("no timestamp for block {}", log.block))?;
        match decode_transfer_log(&log, ts, reg) {
            Ok(mut ts) => transfers.append(&mut ts),
            Err(e) => rep.fail(e),
        }
        match decode_delegation_log(&log, reg) {
            Ok(Some(e)) => events.push(e),
            Ok(None) => {}
            Err(e) => rep.fail(e),
        }
    }
    // §6.1: the kept events, compared with `expected_events`.
    let kept = kept_events(&events, reg, u64::MAX, u64::MAX)?;
    let got_events: Vec<String> =
        kept.iter().map(|e| format!("{:?} {:?} {} {}", e.position, e.kind, e.w1, e.w2)).collect();
    let mut want_events = Vec::new();
    if let Some(ee) = root.get("expected_events") {
        // A kept event is (position, kind, w1, w2) (P26 §6.1).
        for e in arr(ee, "expected_events")? {
            let position = (u64_at(e, "block")?, u64_at(e, "tx_index")?, u64_at(e, "log_index")?);
            let kind = match str_at(e, "kind")? {
                "REGISTER" => EventKind::Register,
                "REVOKE" => EventKind::Revoke,
                other => return Err(format!("unknown event kind {:?}", other)),
            };
            let (w1, w2) = (Address::parse(str_at(e, "from")?)?, Address::parse(str_at(e, "to")?)?);
            want_events.push(format!("{:?} {:?} {} {}", position, kind, w1, w2));
        }
    }
    rep.eq("decoded delegation events", got_events, want_events);
    if let Some(bad) = root.get("malformed_logs") {
        for (i, l) in arr(bad, "malformed_logs")?.iter().enumerate() {
            let log = parse_log(l)?;
            let ts = *stamps.get(&log.block).ok_or_else(|| format!("no timestamp for block {}", log.block))?;
            let rejected = decode_transfer_log(&log, ts, reg).is_err() || decode_delegation_log(&log, reg).is_err();
            rep.eq(&format!("malformed log {} rejected", i), rejected, true);
        }
    }
    let canonical = canonical_transfers(&transfers, u64::MAX)?;
    let got: Vec<String> = canonical
        .iter()
        .map(|t| {
            format!(
                "[{}, {}, {}, {}, {}, 0x{}, {}, {}, {}, {}, {}]",
                t.block,
                t.tx_index,
                t.log_index,
                t.batch_pos,
                t.timestamp,
                hex(&t.tx_hash),
                reg.address_of(t.collection),
                t.token,
                t.from,
                t.to,
                t.amount
            )
        })
        .collect();
    let mut want = Vec::new();
    let empty = Value::Array(Vec::new());
    for e in arr(root.get("expected_transfers").unwrap_or(&empty), "expected_transfers")? {
        let f = arr(e, "expected transfer")?;
        if f.len() != 11 {
            return Err("expected transfer tuple does not have 11 fields".into());
        }
        let n = |i: usize| f[i].number_text().map(str::to_string).ok_or(format!("tuple field {} is not a number", i));
        let s = |i: usize| f[i].as_str().map(str::to_lowercase).ok_or(format!("tuple field {} is not a string", i));
        want.push(format!(
            "[{}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}]",
            n(0)?,
            n(1)?,
            n(2)?,
            n(3)?,
            n(4)?,
            s(5)?,
            s(6)?,
            u256_value(&f[7], "token id")?,
            s(8)?,
            s(9)?,
            n(10)?
        ));
    }
    rep.eq("decoded transfer count", got.len(), want.len());
    for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        rep.eq(&format!("transfer {}", i), g, w);
    }
    Ok(())
}

/// One cutoff case (§4.1, §4.2): `(B, T)`, or `NoResult` when there is no
/// cutoff. The date must be a cycle date (`cycle::day_number`), and the
/// header numbers, their timestamps and the finalized number are `uint64`
/// (P28 §2.3).
fn cutoff_of(c: &Value) -> Result<(u64, u64), ReadError> {
    let n = cycle::day_number(in_str(c, "date")?).map_err(ReadError::NoResult)?;
    let mut headers = BTreeMap::new();
    for (b, ts) in obj(field(c, "headers")?, "headers")? {
        let t = ts
            .as_u64()
            .ok_or_else(|| malformed(format!("block {}'s header timestamp {} is not a uint64", b, show(Some(ts)))))?;
        headers.insert(block_key(b)?, t);
    }
    let finalized = in_u64(c, "finalized")?;
    cycle::cutoff(&headers, finalized, cycle::boundary(n)).map_err(ReadError::NoResult)
}

fn run_cutoff(rep: &mut Report, c: &Value) -> Result<(), String> {
    let want = get(c, "expected")?;
    match cutoff_of(c) {
        Ok((b, t)) => {
            rep.eq("cutoff block", b, u64_at(want, "block")?);
            rep.eq("cutoff timestamp", t, u64_at(want, "timestamp")?);
        }
        Err(ReadError::NoResult(e)) => rep.fail(format!("cutoff: {}", e)),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// `cutoff_invalid`: cases with no cutoff, and so no result: a header set
/// out of order or with no straddling pair, `b + 1` not finalized, or a date
/// that is not a cycle date (§4.1).
fn run_cutoff_invalid(rep: &mut Report, cases: &Value) -> Result<(), String> {
    for (i, c) in arr(cases, "cutoff_invalid")?.iter().enumerate() {
        let none = match cutoff_of(c) {
            Ok(_) => false,
            Err(ReadError::NoResult(_)) => true,
            Err(e) => return Err(e.into()),
        };
        rep.eq(&format!("cutoff case {} has no result", i), none, true);
    }
    Ok(())
}

/// `registry_hashes`: the §10 registry hash of `tdh-v1.4` with overrides.
fn run_registry(rep: &mut Report, cases: &Value) -> Result<(), String> {
    for (i, c) in arr(cases, "registry_hashes")?.iter().enumerate() {
        let reg = registry_of(c.get("params"))?;
        let got = format!("0x{}", hex(&reg.registry_hash()));
        rep.eq(&format!("registry hash {}", i), got.as_str(), str_at(c, "hash")?);
    }
    Ok(())
}

fn run_days(rep: &mut Report, days: &Value, reg: &Registry) -> Result<(), String> {
    for (i, d) in arr(days, "days")?.iter().enumerate() {
        let t = u64_at(d, "T")?;
        let a = u64_at(d, "acquired")?;
        let want = u64_at(d, "expected")?;
        match cycle::whole_days(t, a, reg.day_s.into()) {
            Ok(got) => rep.eq(&format!("days[{}]", i), got, want),
            Err(e) => rep.fail(format!("days[{}]: {}", i, e)),
        }
    }
    Ok(())
}

fn dump_output(rep: &mut Report, out: &CycleOutput) {
    let e = &out.eligibility;
    rep.dump.push(format!(
        "H = {}, G = {}, Nc = {:?}, eligible Memes = {}, seasons = {:?}, boostable = {:?}",
        e.h,
        e.gradient_count,
        e.nextgen_counts,
        e.eligible_memes.len(),
        e.seasons.iter().map(|s| s.id).collect::<Vec<_>>(),
        e.boostable.iter().map(|s| s.id).collect::<Vec<_>>()
    ));
    for (k, r) in &e.rates {
        rep.dump.push(format!("rate {} = {}", token_label(k), r));
    }
    for (kind, recs) in [("wallet", out.wallets.values().collect::<Vec<_>>()), ("identity", out.identities.values().collect())] {
        for r in recs {
            rep.dump.push(format!(
                "{} {} ({} wallets): balance {} raw {} base {} beta {} final {} rate_e4 {}",
                kind,
                r.key,
                r.wallets.len(),
                r.balance,
                r.raw,
                r.base,
                r.beta,
                r.final_tdh,
                r.rate_e4
            ));
        }
    }
    rep.dump.push(format!("totals {:?}", out.totals));
}

/// The P26 §10 registry fields a vector's `params` may name.
const REGISTRY_NAMES: [&str; 31] = [
    "memes",
    "gradients",
    "nextgen",
    "nextgen_collection_divisor",
    "sinks",
    "eligibility_min_age_s",
    "day_s",
    "firstgm_id",
    "firstgm_edition_adjustment",
    "firstgm_burn_tx",
    "edition_floor_cap",
    "edition_floor_threshold",
    "manifold_lazy_claim",
    "gradient_rate_minimum",
    "delegation",
    "consolidation_use_case",
    "consolidation_collections",
    "consolidation_max_wallets",
    "consolidation_ungated_max_wallets",
    "consolidation_gate_activation_s",
    "season_bonus",
    "last_boosted_season",
    "additional_set_first",
    "additional_set_ratio",
    "genesis_ids",
    "genesis_bonus",
    "nakamoto_ids",
    "nakamoto_bonus",
    "gradient_bonus",
    "gradient_max_count",
    "season_starts",
];

/// Required fields of a transfer and a delegation event.
const TRANSFER_FIELDS: [&str; 11] =
    ["block", "tx_index", "log_index", "batch_pos", "timestamp", "tx", "contract", "token", "from", "to", "amount"];
const EVENT_FIELDS: [&str; 7] = ["block", "tx_index", "log_index", "kind", "from", "to", "collection"];
/// A consolidation event's optional members: `use_case`, and `timestamp`,
/// its block's header timestamp (P26 §6.2).
const EVENT_OPTIONAL: [&str; 2] = ["use_case", "timestamp"];
/// `cycle`'s members.
const CYCLE_FIELDS: [&str; 2] = ["block", "timestamp"];
const LOG_FIELDS: [&str; 7] =
    ["address", "topics", "data", "blockNumber", "transactionIndex", "logIndex", "transactionHash"];
const CUTOFF_FIELDS: [&str; 3] = ["date", "headers", "finalized"];
/// `consolidation`'s members, of which it names one (§6.0).
const SOURCE_FIELDS: [&str; 2] = ["through", "membership"];

/// Check the entire file before reading individual inputs. Require known
/// top-level keys, the expected container types and each entry's required
/// fields. Reject extra fields in the cycle, transfers and delegation events.
/// Ignore unused fields such as `blockHash` on a raw log.
///
/// Check event kinds, transfer contracts, raw log timestamps and registry
/// parameter names. A `consolidation` object must have just one field,
/// `through` or `membership`. Membership is a list of lists.
///
/// A malformed file fails here even when a test expects an invalid input.
/// [`run_file`] and [`json::parse`] already reject invalid UTF-8, malformed JSON,
/// lone surrogate escapes and duplicate fields.
fn check_format(root: &Value) -> Result<(), String> {
    // the format's top-level keys, and no other
    for (k, _) in obj(root, "vector")? {
        let k = k.as_str();
        let known = METADATA.contains(&k) || CYCLE_INPUTS.contains(&k) || UNIT_KEYS.contains(&k);
        if !known && k != "legacy_expected" && k != "effective_time_variant" {
            return Err(format!("unknown vector key {:?}", k));
        }
    }
    for k in ["params", "cycle", "timestamps", "claim_max", "cutoff", "consolidation"] {
        if let Some(x) = root.get(k) {
            obj(x, k)?;
        }
    }
    let lists: [(&str, &[&str]); 4] = [
        ("transfers", &TRANSFER_FIELDS),
        ("consolidation_events", &EVENT_FIELDS),
        ("raw_logs", &LOG_FIELDS),
        ("cutoff_invalid", &CUTOFF_FIELDS),
    ];
    let has_fields = |e: &Value, what: &str, fields: &[&str]| -> Result<(), String> {
        let members = obj(e, what)?;
        match fields.iter().find(|f| !members.iter().any(|(m, _)| m == *f)) {
            Some(f) => Err(format!("{} has no {:?}", what, f)),
            None => Ok(()),
        }
    };
    // the format's own objects name no other member (E13)
    let only_fields = |e: &Value, what: &str, allowed: &[&str]| -> Result<(), String> {
        match obj(e, what)?.iter().find(|(m, _)| !allowed.contains(&m.as_str())) {
            Some((m, _)) => Err(format!("{} has the member {:?}, which the format does not name", what, m)),
            None => Ok(()),
        }
    };
    let event_members: Vec<&str> = EVENT_FIELDS.iter().chain(EVENT_OPTIONAL.iter()).copied().collect();
    for (k, fields) in lists {
        let Some(x) = root.get(k) else { continue };
        for e in arr(x, k)? {
            has_fields(e, &format!("an entry of {}", k), fields)?;
            match k {
                "transfers" => only_fields(e, "a transfer", &TRANSFER_FIELDS)?,
                "consolidation_events" => only_fields(e, "a consolidation event", &event_members)?,
                _ => {}
            }
            match k {
                "transfers" => {
                    if e.get("contract").and_then(Value::as_str).and_then(Collection::from_name).is_none() {
                        return Err(format!(
                            "a transfer's contract {} is not memes, gradients or nextgen",
                            show(e.get("contract"))
                        ));
                    }
                }
                "consolidation_events" => {
                    if !matches!(e.get("kind").and_then(Value::as_str), Some("REGISTER") | Some("REVOKE")) {
                        return Err(format!("unknown consolidation event kind {}", show(e.get("kind"))));
                    }
                }
                "cutoff_invalid" => {
                    obj(get(e, "headers")?, "a cutoff's headers")?;
                }
                _ => {}
            }
        }
    }
    if let Some(c) = root.get("cutoff") {
        has_fields(c, "cutoff", &CUTOFF_FIELDS)?;
        obj(get(c, "headers")?, "a cutoff's headers")?;
    }
    // a vector with cycle inputs or expected values is a cycle
    let cycle_keys = ["transfers", "consolidation_events", "raw_logs", "claim_max", "expected", "expected_invalid", "consolidation"];
    if root.get("cycle").is_none() && cycle_keys.iter().any(|k| root.get(k).is_some()) {
        return Err("a vector with cycle inputs or expected values needs \"cycle\"".into());
    }
    if let Some(c) = root.get("cycle") {
        get(c, "block")?;
        get(c, "timestamp")?;
        only_fields(c, "cycle", &CYCLE_FIELDS)?;
    }
    if root.get("raw_logs").and_then(Value::as_array).is_some_and(|l| !l.is_empty()) && root.get("timestamps").is_none() {
        return Err("raw_logs without timestamps".into());
    }
    if let Some(p) = root.get("params") {
        if let Some((name, _)) = obj(p, "params")?.iter().find(|(n, _)| !REGISTRY_NAMES.contains(&n.as_str())) {
            return Err(format!("unknown registry parameter {:?}", name));
        }
    }
    // §6.0: one source, `through` or `membership`, and no other member (E13)
    if let Some(c) = root.get("consolidation") {
        only_fields(c, "consolidation", &SOURCE_FIELDS)?;
        if obj(c, "consolidation")?.len() != 1 {
            return Err("consolidation names one source, \"through\" or \"membership\"".into());
        }
        if let Some(m) = c.get("membership") {
            for id in arr(m, "consolidation's membership")? {
                arr(id, "an identity of consolidation's membership")?;
            }
        }
    }
    Ok(())
}

const METADATA: [&str; 4] = ["description", "derivation", "cycle", "params"];
const CYCLE_INPUTS: [&str; 5] = ["transfers", "consolidation_events", "claim_max", "raw_logs", "consolidation"];
const UNIT_KEYS: [&str; 12] = [
    "expected",
    "expected_invalid",
    "arithmetic",
    "logs",
    "timestamps",
    "expected_transfers",
    "expected_events",
    "malformed_logs",
    "cutoff",
    "cutoff_invalid",
    "days",
    "registry_hashes",
];

fn run_root(rep: &mut Report, root: &Value, verbose: bool) -> Result<(), String> {
    check_format(root)?;
    // A registry value outside its type is no registry: an
    // `expected_invalid` vector passes on it, and any other vector fails.
    let registry = registry_of(root.get("params"));
    for (k, _) in obj(root, "vector")? {
        if k == "legacy_expected" || k == "effective_time_variant" {
            rep.notes.push(format!("{} not checked: it describes a rule other than TDH v1.4", k));
        }
    }
    // the cycle's output and its rule version, which its source sets (§6.0)
    let compute = |reg: &Registry| -> Result<(CycleOutput, &'static str), ReadError> {
        let input = cycle_input(root, reg)?;
        let out = snapshot::compute(&input, reg).map_err(ReadError::NoResult)?;
        Ok((out, input.consolidation.rule_version()))
    };
    if let Some(reason) = root.get("expected_invalid") {
        // The input has no result: reading it (a value outside its type),
        // decoding it or the computation must refuse it.
        let reason = reason.as_str().ok_or("expected_invalid is not a string")?;
        match registry.clone().and_then(|reg| compute(&reg)) {
            Ok(_) => rep.fail(format!("input accepted, expected no result: {}", reason)),
            Err(ReadError::NoResult(e)) => {
                rep.eq("input rejected", true, true);
                if verbose {
                    rep.dump.push(format!("rejected: {}", e));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    let reg = match registry {
        Ok(reg) => reg,
        // a malformed registry: the `expected_invalid` check above passed
        // on it, and nothing else can run without a registry
        Err(ReadError::NoResult(_)) if root.get("expected_invalid").is_some() => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if let Some(exp) = root.get("expected") {
        match compute(&reg) {
            Ok((out, rule_version)) => {
                check_expected(rep, &out, rule_version, exp, &reg)?;
                if verbose {
                    dump_output(rep, &out);
                }
            }
            Err(ReadError::NoResult(e)) => rep.fail(format!("cycle computation failed: {}", e)),
            Err(e) => return Err(e.into()),
        }
    } else if root.get("expected_invalid").is_none() && CYCLE_INPUTS.iter().any(|k| root.get(k).is_some()) {
        rep.fail("cycle inputs without expected values".into());
    }
    if let Some(a) = root.get("arithmetic") {
        run_arithmetic(rep, a, &reg)?;
    }
    if root.get("logs").is_some() {
        run_logs(rep, root, &reg)?;
    }
    if let Some(c) = root.get("cutoff") {
        run_cutoff(rep, c)?;
    }
    if let Some(c) = root.get("cutoff_invalid") {
        run_cutoff_invalid(rep, c)?;
    }
    if let Some(r) = root.get("registry_hashes") {
        run_registry(rep, r)?;
    }
    if let Some(d) = root.get("days") {
        run_days(rep, d, &reg)?;
    }
    Ok(())
}

/// Run one vector file.
pub fn run_file(path: &Path, verbose: bool) -> Report {
    let mut rep = Report {
        name: path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
        ..Default::default()
    };
    // A vector file is UTF-8 (RFC 8259 §8.1, I-JSON §2.1); bytes that are
    // not make it no vector.
    let result = std::fs::read(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))
        .and_then(|bytes| String::from_utf8(bytes).map_err(|e| format!("the file is not UTF-8: {}", e.utf8_error())))
        .and_then(|text| json::parse(&text))
        .and_then(|root| run_root(&mut rep, &root, verbose));
    if let Err(e) = result {
        rep.fail(format!("vector error: {}", e));
    }
    rep
}

/// Every `*.json` file of a directory, sorted by name.
pub fn vector_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot list {}: {}", dir.display(), e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .collect();
    files.sort();
    Ok(files)
}

/// The registry (with the vector's `params` applied) and the canonical
/// cycle input of a scenario vector, for tools built on this crate. The
/// outer `Err` is an error of the vector, found over the whole file before
/// any value is read, as the runner finds it: bytes that are not UTF-8, a
/// text that is not JSON, a string with a lone or reversed surrogate escape,
/// a member named twice, a missing field, a container of the wrong kind, an
/// unknown top-level key, registry name or event kind, or a member the
/// format does not name in the cycle, a transfer or a consolidation event
/// ([`check_vector_format`]). The inner `Err` is an input that has no
/// result: a value outside its type, a registry value included, or a log,
/// header or position that the calculation rejects.
pub fn load_cycle(path: &Path) -> Result<Result<(Registry, CycleInput), String>, String> {
    // As `run_file` reads a vector: bytes that are not UTF-8 are no vector.
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let text = String::from_utf8(bytes).map_err(|e| format!("the file is not UTF-8: {}", e.utf8_error()))?;
    let root = json::parse(&text)?;
    load_cycle_root(&root).map_err(|e| format!("{}: {}", path.display(), e))
}

/// Load an already parsed vector. As in [`load_cycle`], check the whole
/// document before reading individual values at their required types.
pub fn load_cycle_root(root: &Value) -> Result<Result<(Registry, CycleInput), String>, String> {
    check_format(root)?;
    if root.get("cycle").is_none() {
        return Err("no cycle inputs".into());
    }
    match registry_of(root.get("params")).and_then(|reg| Ok((cycle_input(root, &reg)?, reg))) {
        Ok((input, reg)) => Ok(Ok((reg, input))),
        Err(ReadError::NoResult(e)) => Ok(Err(e)),
        Err(ReadError::Format(e)) => Err(e),
    }
}

/// One `cutoff` case, read as the runner reads `cutoff` and
/// `cutoff_invalid`: `(B, T)`, with the same two levels of error as
/// [`load_cycle`]. The inner `Err` is no cutoff: a date that is not a cycle
/// date, a header key that is not the canonical decimal of a `uint64`, a
/// header number, timestamp or finalized number outside `uint64`, or a
/// set of headers that fails the cutoff checks in section 4.2.
pub fn load_cutoff(case: &Value) -> Result<Result<(u64, u64), String>, String> {
    match cutoff_of(case) {
        Ok(bt) => Ok(Ok(bt)),
        Err(ReadError::NoResult(e)) => Ok(Err(e)),
        Err(ReadError::Format(e)) => Err(e),
    }
}

/// Check the entire document before reading values. Return `Err` for
/// unknown top-level keys or extra fields in the cycle, transfers or events.
/// [`load_cycle`], [`run_file`] and [`json::parse`] already reject invalid UTF-8,
/// malformed JSON, lone surrogate escapes and duplicate fields.
pub fn check_vector_format(root: &Value) -> Result<(), String> {
    check_format(root)
}
