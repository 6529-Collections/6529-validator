//! Parse the TDH examples into this crate's types. See the vector format
//! in `vectors/tdh/README.md`. The runner distinguishes two kinds of error.
//!
//! - A file that is not in the format is no vector at all ([`NoVector`]): a
//!   text that is not JSON, an object that names one member twice, a missing
//!   required field, a container of the wrong kind, an unknown top-level key
//!   or registry name, an event `kind` or a transfer `contract` outside the
//!   format. [`parse`] checks the whole file's format before any value is
//!   read, so such a fault is found first, whatever else the file holds.
//! - In a file that is in the format, every input value is read at its type
//!   ("Types", P26 §3.1, §3.2, §5.2 and §10): a value outside its type, or
//!   written another way (a string, a fraction, an exponent, `-0`, a sign on
//!   an unsigned field, a map key that is not the canonical decimal of its
//!   integer), makes the input malformed, with no result ([`OutOfType`]).
//!   Nothing is cut to fit or read as a wider number.
//!
//! Expected values are read leniently ([`u64_of`], [`u256_of`]): they are not
//! inputs.

#![allow(dead_code)]

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use tdh_b::decode::{DelegationEvent, DelegationKind, RawLog, Transfer};
use tdh_b::primitives::{b256_from_hex, from_hex, Address, B256};
use tdh_b::tdh::{CycleInput, Grouping, InputInvalid, TokenKey};
use tdh_b::{Registry, U256};

/// `vectors/tdh` at the repository root.
pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("vectors").join("tdh")
}

/// Examples with format errors in `vectors/tdh-no-vector`.
pub fn no_vector_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("vectors").join("tdh-no-vector")
}

/// Examples of the `tdh-v1.5` wallet grouping inputs in `vectors/tdh-v15`.
pub fn v15_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("vectors").join("tdh-v15")
}

/// `vectors/tdh-v15-no-vector`: tdh-v1.5's files that are no vector.
pub fn v15_no_vector_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("vectors").join("tdh-v15-no-vector")
}

/// Parses one vector file of `dir`, which must be in the format.
pub fn load_from(dir: &Path, name: &str) -> Value {
    let path = dir.join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_bytes(&bytes, &[]).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Parses one vector file, which must be in the format.
pub fn load(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_bytes(&bytes, &[]).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Files that are no vector

/// A format error invalidates the entire file, whatever outcome it expects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoVector(pub String);

impl fmt::Display for NoVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no vector: {}", self.0)
    }
}

fn no_vector(why: impl Into<String>) -> NoVector {
    NoVector(why.into())
}

/// The format's top-level keys.
pub const TOP_LEVEL: &[&str] = &[
    "description",
    "derivation",
    "params",
    "cycle",
    "transfers",
    "consolidation_events",
    "raw_logs",
    "timestamps",
    "claim_max",
    "expected",
    "expected_invalid",
    "logs",
    "expected_transfers",
    "expected_events",
    "malformed_logs",
    "arithmetic",
    "cutoff",
    "cutoff_invalid",
    "days",
    "registry_hashes",
    "legacy_expected",
    "effective_time_variant",
    // P26 §6.0 (tdh-v1.5): the cycle's consolidation source
    "consolidation",
];

/// The names of P26 §10's record, the only names `params` may give.
pub const REGISTRY_NAMES: &[&str] = &[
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

/// A transfer's eleven fields, all required.
const TRANSFER_KEYS: &[&str] =
    &["block", "tx_index", "log_index", "batch_pos", "timestamp", "tx", "contract", "token", "from", "to", "amount"];

/// A consolidation event's required fields; `use_case` and `timestamp` may
/// follow.
const EVENT_KEYS: &[&str] = &["block", "tx_index", "log_index", "kind", "from", "to", "collection"];

/// A delegation event may include a use case and the time of its block.
const EVENT_OPTIONAL: &[&str] = &["use_case", "timestamp"];

/// A raw log's required fields. `removed` may be given; other members of an
/// `eth_getLogs` entry, such as `blockHash`, are not read.
const RAW_LOG_KEYS: &[&str] =
    &["address", "topics", "data", "blockNumber", "transactionIndex", "logIndex", "transactionHash"];

/// A cutoff case's required fields.
const CUTOFF_KEYS: &[&str] = &["date", "headers", "finalized"];

/// Read UTF-8 with no byte order mark. Reject malformed sequences such
/// as `FF` or `ED A0 80` before passing the text to [`parse`].
pub fn parse_bytes(bytes: &[u8], extra: &[&str]) -> Result<Value, NoVector> {
    let text = std::str::from_utf8(bytes).map_err(|e| no_vector(format!("not UTF-8: {e}")))?;
    if text.starts_with('\u{feff}') {
        return Err(no_vector("the text starts with a byte order mark"));
    }
    parse(text, extra)
}

/// Parses a vector's text and checks the whole file's format before any of
/// its values is read as an input. `extra` names top-level keys that a
/// caller adds to the format (the difftest's `difftest` and
/// `registry_hash`).
///
/// Every string, including each field name, must contain Unicode scalar
/// values. A high surrogate escape must have a low surrogate escape
/// directly after it. The JSON reader rejects lone and reversed escapes.
pub fn parse(text: &str, extra: &[&str]) -> Result<Value, NoVector> {
    // RFC 8259: a leading zero such as `01`, a `+` sign, `NaN` and a trailing
    // comma are not JSON
    let v: Value = serde_json::from_str(text).map_err(|e| no_vector(format!("not JSON: {e}")))?;
    if let Some(name) = duplicate_member(text) {
        return Err(no_vector(format!("an object names the member {name:?} twice")));
    }
    check_format(&v, extra)?;
    Ok(v)
}

/// The first member name that one object of `text` names twice, compared
/// after unescaping (`"a"` and `"a"` are one name). `text` is JSON
/// (serde_json has parsed it), which keeps the scan simple: a string token is
/// a member name exactly when a `:` follows it, and a `"` or `\` byte inside a
/// string is always escaped.
pub fn duplicate_member(text: &str) -> Option<String> {
    let b = text.as_bytes();
    // one entry per open container: the names seen, for an object
    let mut open: Vec<Option<BTreeSet<String>>> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => open.push(Some(BTreeSet::new())),
            b'[' => open.push(None),
            b'}' | b']' => {
                open.pop();
            }
            b'"' => {
                let start = i;
                i += 1;
                while b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                let end = i + 1;
                let mut j = end;
                while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
                    j += 1;
                }
                if j < b.len() && b[j] == b':' {
                    let name: String = serde_json::from_str(&text[start..end]).expect("a JSON string");
                    if let Some(Some(names)) = open.last_mut() {
                        if !names.insert(name.clone()) {
                            return Some(name);
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// An object with the `required` fields; with `only`, no other key.
fn object_with_fields<'a>(
    v: &'a Value,
    what: &str,
    required: &[&str],
    only: Option<&[&str]>,
) -> Result<&'a serde_json::Map<String, Value>, NoVector> {
    let obj = v.as_object().ok_or_else(|| no_vector(format!("{what} is not a JSON object")))?;
    if let Some(k) = required.iter().find(|k| !obj.contains_key(**k)) {
        return Err(no_vector(format!("{what} has no {k}")));
    }
    if let Some(only) = only {
        if let Some(k) = obj.keys().find(|k| !only.contains(&k.as_str())) {
            return Err(no_vector(format!("{what} has an unknown key {k:?}")));
        }
    }
    Ok(obj)
}

/// A JSON array whose entries are objects, each checked by `entry`.
fn array_of(v: &Value, what: &str, entry: impl Fn(&Value) -> Result<(), NoVector>) -> Result<(), NoVector> {
    let items = v.as_array().ok_or_else(|| no_vector(format!("{what} is not a JSON array")))?;
    items.iter().try_for_each(|x| match x {
        Value::Object(_) => entry(x),
        _ => Err(no_vector(format!("an entry of {what} is not a JSON object"))),
    })
}

/// `params`: a JSON object naming fields of P26 §10's record only.
fn check_params(p: &Value) -> Result<(), NoVector> {
    let obj = p.as_object().ok_or_else(|| no_vector("params is not a JSON object"))?;
    match obj.keys().find(|k| !REGISTRY_NAMES.contains(&k.as_str())) {
        Some(k) => Err(no_vector(format!("unknown registry name {k:?}"))),
        None => Ok(()),
    }
}

fn check_raw_log(l: &Value) -> Result<(), NoVector> {
    object_with_fields(l, "a raw log", RAW_LOG_KEYS, None).map(drop)
}

fn check_cutoff_case(c: &Value) -> Result<(), NoVector> {
    let obj = object_with_fields(c, "a cutoff case", CUTOFF_KEYS, None)?;
    match obj["headers"] {
        Value::Object(_) => Ok(()),
        _ => Err(no_vector("a cutoff case's headers is not a JSON object")),
    }
}

/// The format of the whole file (the vector format's list of files that are
/// no vector), checked before any value is read.
pub fn check_format(v: &Value, extra: &[&str]) -> Result<(), NoVector> {
    let top = v.as_object().ok_or_else(|| no_vector("the file is not a JSON object"))?;
    if let Some(k) = top.keys().find(|k| !TOP_LEVEL.contains(&k.as_str()) && !extra.contains(&k.as_str())) {
        return Err(no_vector(format!("unknown top-level key {k:?}")));
    }
    let has = |k: &str| top.contains_key(k);
    let non_empty = |k: &str| top.get(k).and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    if let Some(p) = top.get("params") {
        check_params(p)?;
    }
    if let Some(cases) = top.get("registry_hashes") {
        array_of(cases, "registry_hashes", |c| c.get("params").map_or(Ok(()), check_params))?;
    }
    // `cycle`, with its block and timestamp, in a vector with cycle inputs or
    // an expected block; `timestamps` beside decoding-only `logs` is none
    let cycle_inputs =
        ["transfers", "consolidation_events", "raw_logs", "claim_max", "expected", "expected_invalid", "consolidation"];
    let needs_cycle =
        cycle_inputs.iter().any(|k| has(k)) || (has("timestamps") && !has("logs") && !has("malformed_logs"));
    match top.get("cycle") {
        Some(c) => object_with_fields(c, "cycle", &["block", "timestamp"], Some(&["block", "timestamp"])).map(drop)?,
        None if needs_cycle => return Err(no_vector("no cycle")),
        None => {}
    }
    if let Some(t) = top.get("transfers") {
        array_of(t, "transfers", |x| {
            object_with_fields(x, "a transfer", TRANSFER_KEYS, Some(TRANSFER_KEYS))?;
            match x["contract"].as_str() {
                Some("memes" | "gradients" | "nextgen") => Ok(()),
                _ => Err(no_vector(format!(
                    "a transfer's contract {} is not memes, gradients or nextgen",
                    x["contract"]
                ))),
            }
        })?;
    }
    if let Some(e) = top.get("consolidation_events") {
        let allowed: Vec<&str> = EVENT_KEYS.iter().chain(EVENT_OPTIONAL).copied().collect();
        array_of(e, "consolidation_events", |x| {
            object_with_fields(x, "a consolidation event", EVENT_KEYS, Some(&allowed))?;
            match x["kind"].as_str() {
                Some("REGISTER" | "REVOKE") => Ok(()),
                _ => Err(no_vector(format!("a consolidation event's kind {} is not REGISTER or REVOKE", x["kind"]))),
            }
        })?;
    }
    for k in ["raw_logs", "logs", "malformed_logs"] {
        if let Some(l) = top.get(k) {
            array_of(l, k, check_raw_log)?;
        }
    }
    for k in ["timestamps", "claim_max", "cutoff"] {
        if top.get(k).is_some_and(|x| !x.is_object()) {
            return Err(no_vector(format!("{k} is not a JSON object")));
        }
    }
    // §6.0: one member, `through` or `membership`; a membership is a list
    // of lists (their values are read later, at their types)
    if let Some(c) = top.get("consolidation") {
        let obj = object_with_fields(c, "consolidation", &[], Some(&["through", "membership"]))?;
        if obj.len() != 1 {
            return Err(no_vector("consolidation names neither or both of through and membership"));
        }
        if let Some(m) = obj.get("membership") {
            let ids = m.as_array().ok_or_else(|| no_vector("consolidation's membership is not a JSON array"))?;
            if ids.iter().any(|id| !id.is_array()) {
                return Err(no_vector("an identity of consolidation's membership is not a JSON array"));
            }
        }
    }
    if ["raw_logs", "logs", "malformed_logs"].iter().any(|k| non_empty(k)) && !has("timestamps") {
        return Err(no_vector("raw logs without timestamps"));
    }
    if let Some(c) = top.get("cutoff") {
        check_cutoff_case(c)?;
    }
    if let Some(cs) = top.get("cutoff_invalid") {
        array_of(cs, "cutoff_invalid", check_cutoff_case)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Inputs with no result

/// The sections that type a block number, an index or a timestamp: P26
/// §3.2 makes them P28 §2.3's `uint64`.
pub const UINT64_SECTIONS: &str = "3.2/P28 2.3";

/// The type of a map key that names a block number (`timestamps`, a cutoff's
/// `headers`): the canonical decimal of a `uint64`.
pub const BLOCK_KEY: &str = "canonical decimal uint64";

/// The type of a `claim_max` key: the canonical decimal of a `uint256` token
/// id.
pub const TOKEN_KEY: &str = "canonical decimal uint256";

/// A value outside its field's type, or written another way: the input is
/// malformed and has no result (P26 §3.1, §3.2, §5.2, §10; the vector
/// format's "Types", vectors 68-71, 75, 77-84).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutOfType {
    /// The field, as `params.day_s`, `raw_logs.removed`, `timestamps key`.
    pub field: String,
    /// The type it has, as `uint32`.
    pub ty: &'static str,
    /// The sections that give the type, in the form of
    /// [`InputInvalid::section`]: `10` for the registry, `3.1` for
    /// `removed`, [`UINT64_SECTIONS`] for block numbers, indexes and
    /// timestamps.
    pub section: &'static str,
}

impl fmt::Display for OutOfType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed input: {} is not a {} (§{})", self.field, self.ty, self.section)
    }
}

fn out(field: &str, ty: &'static str, section: &'static str) -> OutOfType {
    OutOfType { field: field.to_string(), ty, section }
}

/// Why a vector's input has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoResult {
    /// Malformed, refused while reading: a value outside its type.
    OutOfType(OutOfType),
    /// A decoded transfer in a block `<= B` with an amount of `2^64` or more
    /// (P26 §3.2). The amount is in its `uint256` type; after `B` such a
    /// transfer is not an input, and the reader leaves it out (vector 76).
    AmountTooLarge { key: (u64, u64, u64, u64) },
    /// Invalid by P26, from program B's own checks.
    Invalid(InputInvalid),
}

impl NoResult {
    /// The P26 sections, as [`InputInvalid::section`].
    pub fn section(&self) -> &'static str {
        match self {
            NoResult::OutOfType(e) => e.section,
            NoResult::AmountTooLarge { .. } => "3.2",
            NoResult::Invalid(e) => e.section(),
        }
    }
}

impl fmt::Display for NoResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoResult::OutOfType(e) => write!(f, "{e}"),
            NoResult::AmountTooLarge { key } => {
                write!(f, "a decoded transfer {key:?} in a block <= B with an amount of 2^64 or more (P26 §3.2)")
            }
            NoResult::Invalid(e) => write!(f, "{e}"),
        }
    }
}

impl From<OutOfType> for NoResult {
    fn from(e: OutOfType) -> NoResult {
        NoResult::OutOfType(e)
    }
}

impl From<InputInvalid> for NoResult {
    fn from(e: InputInvalid) -> NoResult {
        NoResult::Invalid(e)
    }
}

// ---------------------------------------------------------------------------
// Typed readers of input values

/// A required field, present once [`check_format`] has passed.
fn field<'a>(obj: &'a Value, what: &str, key: &str) -> &'a Value {
    obj.get(key).unwrap_or_else(|| panic!("{what}: no {key} (check_format refuses this file)"))
}

/// The digits of a JSON number written as a non-negative integer in
/// canonical form: no sign (so no `-0`), fraction or exponent.
/// (`arbitrary_precision` keeps the text as written; JSON itself has no
/// leading zero or `+`.)
fn digits(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => {
            let s = n.to_string();
            (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).then_some(s)
        }
        _ => None,
    }
}

/// A `uint256`: a JSON integer from 0 to `2^256 - 1`.
pub fn read_u256(v: &Value, name: &str, section: &'static str) -> Result<U256, OutOfType> {
    digits(v).and_then(|s| U256::from_dec_str(&s)).ok_or_else(|| out(name, "uint256", section))
}

/// A `uint64`: a JSON integer from 0 to `2^64 - 1`.
pub fn read_u64(v: &Value, name: &str, section: &'static str) -> Result<u64, OutOfType> {
    read_u256(v, name, section).ok().and_then(|x| x.to_u64()).ok_or_else(|| out(name, "uint64", section))
}

/// A `uint32`: a JSON integer from 0 to `2^32 - 1`.
pub fn read_u32(v: &Value, name: &str, section: &'static str) -> Result<u32, OutOfType> {
    read_u64(v, name, section).ok().and_then(|x| u32::try_from(x).ok()).ok_or_else(|| out(name, "uint32", section))
}

/// An `int64`: a JSON integer from `-2^63` to `2^63 - 1`, with a minus sign
/// only on a negative value: `-0` is no integer in canonical form (P26 §3.2,
/// §10).
pub fn read_i64(v: &Value, name: &str, section: &'static str) -> Result<i64, OutOfType> {
    let text = match v {
        Value::Number(n) => n.to_string(),
        _ => return Err(out(name, "int64", section)),
    };
    let magnitude = text.strip_prefix('-').unwrap_or(&text);
    if magnitude.is_empty() || !magnitude.bytes().all(|c| c.is_ascii_digit()) || text == "-0" {
        return Err(out(name, "int64", section));
    }
    text.parse().map_err(|_| out(name, "int64", section))
}

/// A `uint64` written as an `eth_getLogs` quantity: `0x` and hex digits.
pub fn read_quantity(v: &Value, name: &str, section: &'static str) -> Result<u64, OutOfType> {
    v.as_str()
        .filter(|s| s.starts_with("0x"))
        .and_then(U256::from_hex_str)
        .and_then(|x| x.to_u64())
        .ok_or_else(|| out(name, "uint64 quantity", section))
}

/// Whether `k` is the canonical decimal of a non-negative integer: ASCII
/// digits, no sign, no space, and no leading zero unless it is `0`.
pub fn is_canonical_decimal(k: &str) -> bool {
    !k.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) && (k == "0" || !k.starts_with('0'))
}

/// A map key that names a `uint64` (a block number of `timestamps` or of a
/// cutoff's `headers`): its canonical decimal, so two keys never name one
/// block (vectors 82 and 88).
pub fn read_decimal_key(k: &str, name: &str) -> Result<u64, OutOfType> {
    is_canonical_decimal(k)
        .then(|| U256::from_dec_str(k))
        .flatten()
        .and_then(|x| x.to_u64())
        .ok_or_else(|| out(&format!("{name} key"), BLOCK_KEY, UINT64_SECTIONS))
}

/// A JSON boolean.
pub fn read_bool(v: &Value, name: &str, section: &'static str) -> Result<bool, OutOfType> {
    v.as_bool().ok_or_else(|| out(name, "JSON boolean", section))
}

/// A 20-byte address, `0x` and 40 hex digits.
pub fn read_address(v: &Value, name: &str, section: &'static str) -> Result<Address, OutOfType> {
    v.as_str().and_then(Address::from_hex).ok_or_else(|| out(name, "address", section))
}

/// 32 bytes, `0x` and 64 hex digits.
pub fn read_b256(v: &Value, name: &str, section: &'static str) -> Result<B256, OutOfType> {
    v.as_str().filter(|s| s.starts_with("0x")).and_then(b256_from_hex).ok_or_else(|| out(name, "bytes32", section))
}

/// Hex bytes, `0x` and an even number of hex digits.
pub fn read_bytes(v: &Value, name: &str, section: &'static str) -> Result<Vec<u8>, OutOfType> {
    v.as_str().filter(|s| s.starts_with("0x")).and_then(from_hex).ok_or_else(|| out(name, "hex bytes", section))
}

/// A JSON array of one type.
pub fn read_list<T>(
    v: &Value,
    name: &str,
    section: &'static str,
    item: impl Fn(&Value, &str, &'static str) -> Result<T, OutOfType>,
) -> Result<Vec<T>, OutOfType> {
    let items = v.as_array().ok_or_else(|| out(name, "JSON array", section))?;
    items.iter().map(|x| item(x, name, section)).collect()
}

// ---------------------------------------------------------------------------
// Expected values, read leniently (they are not inputs)

pub fn u64_of(v: &Value) -> u64 {
    match v {
        Value::Number(n) => n.as_u64().unwrap_or_else(|| panic!("not a u64: {n}")),
        Value::String(s) => {
            if let Some(h) = s.strip_prefix("0x") {
                u64::from_str_radix(h, 16).unwrap_or_else(|_| panic!("not hex u64: {s}"))
            } else {
                s.parse().unwrap_or_else(|_| panic!("not a u64: {s}"))
            }
        }
        _ => panic!("not a number: {v}"),
    }
}

/// A uint256 from a JSON number (exact, via `arbitrary_precision`) or a string.
pub fn u256_of(v: &Value) -> U256 {
    let s = match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => panic!("not a number: {v}"),
    };
    if s.starts_with("0x") {
        U256::from_hex_str(&s).unwrap_or_else(|| panic!("bad hex: {s}"))
    } else {
        U256::from_dec_str(&s).unwrap_or_else(|| panic!("bad uint256: {s}"))
    }
}

pub fn addr_of(v: &Value) -> Address {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    Address::from_hex(s).unwrap_or_else(|| panic!("bad address: {s}"))
}

pub fn b256_of(v: &Value) -> B256 {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    b256_from_hex(s).unwrap_or_else(|| panic!("bad bytes32: {s}"))
}

/// `memes`, `gradients` or `nextgen`, the only contracts a transfer names
/// (any other is no vector), or, in an expected token key, an address.
pub fn contract_of(name: &str, reg: &Registry) -> Option<Address> {
    match name {
        "memes" => Some(reg.memes),
        "gradients" => Some(reg.gradients),
        "nextgen" => Some(reg.nextgen),
        other => Address::from_hex(other),
    }
}

/// A consolidation event's collection: `memes`, `all` or an address.
pub fn collection_of(name: &str, reg: &Registry) -> Option<Address> {
    match name {
        "memes" => Some(reg.memes),
        "all" => Address::from_hex("0x8888888888888888888888888888888888888888"),
        other => Address::from_hex(other),
    }
}

/// `contract#id` for the keys of `rates` and `tokens`.
pub fn token_key_of(s: &str, reg: &Registry) -> TokenKey {
    let (c, id) = s.split_once('#').unwrap_or_else(|| panic!("bad token key: {s}"));
    let contract = contract_of(c, reg).unwrap_or_else(|| panic!("bad contract: {c}"));
    (contract, U256::from_dec_str(id).unwrap_or_else(|| panic!("bad token id: {s}")))
}

// ---------------------------------------------------------------------------
// The registry and the cycle's inputs

/// The P26 §10 registry with a vector's `params` overrides, by name, each
/// read at its type in §10's record (`uint32`, `uint64`, `uint256`, `int64`,
/// address, `bytes32`, or a list of one). A value outside its type is a
/// malformed registry, with no hash and no cycle (vectors 68, 70 and 75).
/// [`check_format`] has refused an unknown name and a `params` that is not
/// an object.
pub fn registry_with(params: Option<&Value>) -> Result<Registry, OutOfType> {
    let mut reg = Registry::tdh_v1_4();
    let map = match params {
        None => return Ok(reg),
        Some(Value::Object(map)) => map,
        Some(other) => panic!("params is not an object: {other} (check_format refuses this file)"),
    };
    const S: &str = "10";
    for (k, v) in map {
        let name = format!("params.{k}");
        let n = name.as_str();
        match k.as_str() {
            "memes" => reg.memes = read_address(v, n, S)?,
            "gradients" => reg.gradients = read_address(v, n, S)?,
            "nextgen" => reg.nextgen = read_address(v, n, S)?,
            "nextgen_collection_divisor" => reg.nextgen_collection_divisor = read_u64(v, n, S)?,
            "sinks" => reg.sinks = read_list(v, n, S, read_address)?,
            "eligibility_min_age_s" => reg.eligibility_min_age_s = read_u32(v, n, S)?,
            "day_s" => reg.day_s = read_u32(v, n, S)?,
            "firstgm_id" => reg.firstgm_id = read_u256(v, n, S)?,
            "firstgm_edition_adjustment" => reg.firstgm_edition_adjustment = read_i64(v, n, S)?,
            "firstgm_burn_tx" => reg.firstgm_burn_tx = read_b256(v, n, S)?,
            "edition_floor_cap" => reg.edition_floor_cap = read_u64(v, n, S)?,
            "edition_floor_threshold" => reg.edition_floor_threshold = read_u64(v, n, S)?,
            "manifold_lazy_claim" => reg.manifold_lazy_claim = read_address(v, n, S)?,
            "gradient_rate_minimum" => reg.gradient_rate_minimum = read_u32(v, n, S)?,
            "delegation" => reg.delegation = read_address(v, n, S)?,
            "consolidation_use_case" => reg.consolidation_use_case = read_u256(v, n, S)?,
            "consolidation_collections" => reg.consolidation_collections = read_list(v, n, S, read_address)?,
            "consolidation_max_wallets" => reg.consolidation_max_wallets = read_u32(v, n, S)?,
            "consolidation_ungated_max_wallets" => reg.consolidation_ungated_max_wallets = read_u32(v, n, S)?,
            "consolidation_gate_activation_s" => reg.consolidation_gate_activation_s = read_u64(v, n, S)?,
            "season_bonus" => reg.season_bonus = read_u32(v, n, S)?,
            "last_boosted_season" => reg.last_boosted_season = read_u32(v, n, S)?,
            "additional_set_first" => reg.additional_set_first = read_u32(v, n, S)?,
            "additional_set_ratio" => reg.additional_set_ratio = read_u32(v, n, S)?,
            "genesis_ids" => reg.genesis_ids = read_list(v, n, S, read_u256)?,
            "genesis_bonus" => reg.genesis_bonus = read_u32(v, n, S)?,
            "nakamoto_ids" => reg.nakamoto_ids = read_list(v, n, S, read_u256)?,
            "nakamoto_bonus" => reg.nakamoto_bonus = read_u32(v, n, S)?,
            "gradient_bonus" => reg.gradient_bonus = read_u32(v, n, S)?,
            "gradient_max_count" => reg.gradient_max_count = read_u32(v, n, S)?,
            "season_starts" => reg.season_starts = read_list(v, n, S, read_u256)?,
            other => panic!("unknown registry parameter {other} (check_format refuses this file)"),
        }
    }
    Ok(reg)
}

/// A decoded transfer, with its amount: `None` for an amount of `2^64` or
/// more, in its `uint256` type (P26 §3.2: the events' type). Such an amount
/// makes the input invalid in a block `<= B`; after `B` the transfer is no
/// input (vector 76). An amount outside `uint256` is malformed wherever the
/// transfer is (vector 77).
pub fn transfer_of(v: &Value, reg: &Registry) -> Result<(Transfer, Option<u64>), OutOfType> {
    const W: &str = "transfers";
    let get = |k| field(v, W, k);
    let n64 = |k| read_u64(get(k), &format!("transfers.{k}"), UINT64_SECTIONS);
    let contract = get("contract")
        .as_str()
        .and_then(|c| contract_of(c, reg))
        .unwrap_or_else(|| panic!("a transfer's contract {} (check_format refuses this file)", get("contract")));
    let amount = read_u256(get("amount"), "transfers.amount", "3.2")?.to_u64();
    let t = Transfer {
        block: n64("block")?,
        tx_index: n64("tx_index")?,
        log_index: n64("log_index")?,
        batch_pos: n64("batch_pos")?,
        timestamp: n64("timestamp")?,
        tx_hash: read_b256(get("tx"), "transfers.tx", "3.2")?,
        contract,
        token_id: read_u256(get("token"), "transfers.token", "3.2")?,
        from: read_address(get("from"), "transfers.from", "3.2")?,
        to: read_address(get("to"), "transfers.to", "3.2")?,
        amount: amount.unwrap_or(u64::MAX),
    };
    Ok((t, amount))
}

pub fn kind_of(v: &Value) -> Option<DelegationKind> {
    match v.as_str() {
        Some("REGISTER") => Some(DelegationKind::Register),
        Some("REVOKE") => Some(DelegationKind::Revoke),
        _ => None,
    }
}

/// Read the event even if its use case will later exclude it. A missing
/// `use_case` takes the registry's value, which defaults to 999. Read an
/// explicit value as a `uint256`. A missing timestamp counts as earlier
/// than the activation time. When present, it must fit a `uint64`.
/// See vector 99.
pub fn event_of(v: &Value, reg: &Registry) -> Result<DelegationEvent, OutOfType> {
    const W: &str = "consolidation_events";
    let get = |k| field(v, W, k);
    let n64 = |k| read_u64(get(k), &format!("consolidation_events.{k}"), UINT64_SECTIONS);
    Ok(DelegationEvent {
        block: n64("block")?,
        tx_index: n64("tx_index")?,
        log_index: n64("log_index")?,
        kind: kind_of(get("kind"))
            .unwrap_or_else(|| panic!("an event's kind {} (check_format refuses this file)", get("kind"))),
        w1: read_address(get("from"), "consolidation_events.from", "6.1")?,
        w2: read_address(get("to"), "consolidation_events.to", "6.1")?,
        collection: get("collection")
            .as_str()
            .and_then(|c| collection_of(c, reg))
            .ok_or_else(|| out("consolidation_events.collection", "collection name or address", "6.1"))?,
        use_case: match v.get("use_case") {
            None => reg.consolidation_use_case,
            Some(u) => read_u256(u, "consolidation_events.use_case", "3.2/6.1")?,
        },
        timestamp: match v.get("timestamp") {
            None => None,
            Some(t) => Some(read_u64(t, "consolidation_events.timestamp", UINT64_SECTIONS)?),
        },
    })
}

/// An `eth_getLogs` entry. `removed`, when present, is a JSON boolean: any
/// other value (`"false"`, `0`, `null`) is malformed wherever the log is
/// (P26 §3.1, vector 69). Other members, such as `blockHash`, are not read.
pub fn raw_log_of(v: &Value) -> Result<RawLog, OutOfType> {
    const W: &str = "raw_logs";
    let get = |k| field(v, W, k);
    let q = |k| read_quantity(get(k), &format!("raw_logs.{k}"), UINT64_SECTIONS);
    Ok(RawLog {
        address: read_address(get("address"), "raw_logs.address", "3.2")?,
        topics: read_list(get("topics"), "raw_logs.topics", "3.2", read_b256)?,
        data: read_bytes(get("data"), "raw_logs.data", "3.2")?,
        block: q("blockNumber")?,
        tx_index: q("transactionIndex")?,
        log_index: q("logIndex")?,
        tx_hash: read_b256(get("transactionHash"), "raw_logs.transactionHash", "3.2")?,
        removed: match v.get("removed") {
            None => false,
            Some(r) => read_bool(r, "raw_logs.removed", "3.1")?,
        },
    })
}

/// A map from block numbers, each key its canonical decimal, to `uint64`
/// timestamps: `timestamps`, or a cutoff case's `headers`. Every entry is
/// read, used or not. A JSON object never names one key twice ([`parse`]),
/// and with canonical keys no two keys name one block.
pub fn block_map_of(v: &Value, name: &str) -> Result<BTreeMap<u64, u64>, OutOfType> {
    let m = v.as_object().unwrap_or_else(|| panic!("{name} is not an object (check_format refuses this file)"));
    m.iter().map(|(k, t)| Ok((read_decimal_key(k, name)?, read_u64(t, name, UINT64_SECTIONS)?))).collect()
}

/// `timestamps`, typed wherever it appears: with raw logs, with an empty list
/// of them, or with none (vectors 78 and 79). An absent map is empty.
pub fn timestamps_of(v: Option<&Value>) -> Result<BTreeMap<u64, u64>, OutOfType> {
    v.map_or(Ok(BTreeMap::new()), |m| block_map_of(m, "timestamps"))
}

/// A cutoff case's headers, by block number.
pub fn headers_of(c: &Value) -> Result<Vec<(u64, u64)>, OutOfType> {
    Ok(block_map_of(field(c, "cutoff", "headers"), "headers")?.into_iter().collect())
}

/// A cutoff case's `finalized`, a `uint64`.
pub fn finalized_of(c: &Value) -> Result<u64, OutOfType> {
    read_u64(field(c, "cutoff", "finalized"), "finalized", UINT64_SECTIONS)
}

/// `claim_max`: keys the canonical decimals of `uint256` token ids, values
/// `totalMax` as the `uint32` of Manifold's `Claim` (P26 §5.2; vectors 83
/// and 84).
pub fn claim_max_of(v: Option<&Value>) -> Result<BTreeMap<U256, u32>, OutOfType> {
    let Some(m) = v else {
        return Ok(BTreeMap::new());
    };
    let m = m.as_object().unwrap_or_else(|| panic!("claim_max is not an object (check_format refuses this file)"));
    let mut claims = BTreeMap::new();
    for (k, t) in m {
        let id = is_canonical_decimal(k)
            .then(|| U256::from_dec_str(k))
            .flatten()
            .ok_or_else(|| out("claim_max key", TOKEN_KEY, "3.2/5.2"))?;
        claims.insert(id, read_u32(t, "claim_max", "5.2")?);
    }
    Ok(claims)
}

/// The canonical input of a scenario vector: `transfers`,
/// `consolidation_events`, `raw_logs` decoded with `timestamps`, `claim_max`
/// and `cycle`, each value at its type. `v` has passed [`check_format`].
/// P26 §6.0's source as program B takes it: none, the events up to `B`;
/// `through`, a `uint64`; `membership`, each identity a list of addresses
/// (their order and overlap are §6.6's, which `compute_cycle` checks).
pub fn grouping_of(c: Option<&Value>) -> Result<Grouping, NoResult> {
    let Some(c) = c else { return Ok(Grouping::ToCutoff) };
    if let Some(f) = c.get("through") {
        return Ok(Grouping::ToBlock(read_u64(f, "consolidation.through", "6.0")?));
    }
    let ids = c["membership"].as_array().map_or(&[][..], Vec::as_slice);
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let ws = id.as_array().map_or(&[][..], Vec::as_slice);
        out.push(
            ws.iter()
                .map(|w| read_address(w, "consolidation.membership", "6.6"))
                .collect::<Result<Vec<Address>, OutOfType>>()?,
        );
    }
    Ok(Grouping::Chain(out))
}

pub fn cycle_input_of(v: &Value, reg: &Registry) -> Result<CycleInput, NoResult> {
    let cycle = field(v, "vector", "cycle");
    let mut input = CycleInput {
        cutoff_block: read_u64(field(cycle, "cycle", "block"), "cycle.block", UINT64_SECTIONS)?,
        cutoff_timestamp: read_u64(field(cycle, "cycle", "timestamp"), "cycle.timestamp", UINT64_SECTIONS)?,
        ..CycleInput::default()
    };
    let list = |k: &str| -> &[Value] { v.get(k).and_then(Value::as_array).map_or(&[], Vec::as_slice) };
    for t in list("transfers") {
        match transfer_of(t, reg)? {
            (t, Some(_)) => input.transfers.push(t),
            // after B, not an input: left out
            (t, None) if t.block > input.cutoff_block => {}
            (t, None) => return Err(NoResult::AmountTooLarge { key: t.key() }),
        }
    }
    for e in list("consolidation_events") {
        input.delegation_events.push(event_of(e, reg)?);
    }
    input.claim_max = claim_max_of(v.get("claim_max"))?;
    input.grouping = grouping_of(v.get("consolidation"))?;
    // every value of the map is read, whether or not a log uses it
    let timestamps = timestamps_of(v.get("timestamps"))?;
    let logs: Vec<RawLog> = list("raw_logs").iter().map(raw_log_of).collect::<Result<_, _>>()?;
    input.add_logs(&logs, &timestamps, reg)?;
    Ok(input)
}
