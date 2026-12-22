//! Strict decoding of the beacon node REST API's light-client JSON:
//! `/eth/v1/beacon/light_client/bootstrap/{block_root}`, `.../updates` and
//! `.../finality_update`, each `{"version": <fork>, "data": <container>}`.
//!
//! Decoding is strict, in the spirit of P27 section 2.5: every object must
//! have exactly the fields of its fork's container, each once (a duplicate
//! key is an error, never "last one wins"), integers are canonical
//! decimal strings, byte strings are `0x`-prefixed hex of exactly the right
//! length (either case, since servers differ in EIP-55 address case),
//! branches have exactly their fork's length. The declared `version` must
//! be a fork this build knows and must equal the fork the schedule gives for
//! the container's header slot (the attested header for updates); anything
//! else is an error. Decoding does no verification beyond shape: that is
//! [`crate::sync`]'s job.
//!
//! This module is pure: it parses a string the caller fetched.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::config::{Fork, ForkSchedule};
use crate::error::{Error, Result};
use crate::sync::gindices;
use crate::types::{
    BeaconBlockHeader, ExecutionPayloadHeader, ExtraData, LightClientBootstrap, LightClientFinalityUpdate,
    LightClientHeader, LightClientUpdate, Root, SyncAggregate, SyncCommittee, BYTES_PER_LOGS_BLOOM,
    EXECUTION_BRANCH_LEN, SYNC_COMMITTEE_SIZE,
};

fn err(what: impl Into<String>) -> Error {
    Error::Decode(what.into())
}

/// Decodes `0x`-prefixed hex of exactly `N` bytes.
pub fn hex_bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
    let digits = s.strip_prefix("0x").ok_or_else(|| err(format!("hex without 0x prefix: {s:?}")))?;
    if digits.len() != 2 * N {
        return Err(err(format!("expected {N} hex bytes, got {} digits", digits.len())));
    }
    let mut out = [0u8; N];
    for (i, pair) in digits.as_bytes().chunks(2).enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(out)
}

fn hex_vec(s: &str, max: usize) -> Result<Vec<u8>> {
    let digits = s.strip_prefix("0x").ok_or_else(|| err(format!("hex without 0x prefix: {s:?}")))?;
    if digits.len() % 2 != 0 || digits.len() / 2 > max {
        return Err(err(format!("bad hex byte list length {}", digits.len())));
    }
    digits.as_bytes().chunks(2).map(|p| Ok((nibble(p[0])? << 4) | nibble(p[1])?)).collect()
}

fn nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(err("non-hex digit")),
    }
}

fn canonical_decimal(s: &str) -> Result<&[u8]> {
    let b = s.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return Err(err(format!("not a canonical decimal integer: {s:?}")));
    }
    Ok(b)
}

/// Decodes a canonical decimal `uint64` string.
pub fn decimal_u64(s: &str) -> Result<u64> {
    let mut v: u64 = 0;
    for d in canonical_decimal(s)? {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or_else(|| err(format!("uint64 overflow: {s:?}")))?;
    }
    Ok(v)
}

/// Decodes a canonical decimal `uint256` string into little-endian bytes.
pub fn decimal_u256_le(s: &str) -> Result<[u8; 32]> {
    // Four little-endian 64-bit limbs.
    let mut limbs = [0u64; 4];
    for d in canonical_decimal(s)? {
        let mut carry = u128::from(d - b'0');
        for limb in limbs.iter_mut() {
            let x = u128::from(*limb) * 10 + carry;
            *limb = x as u64;
            carry = x >> 64;
        }
        if carry != 0 {
            return Err(err(format!("uint256 overflow: {s:?}")));
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&limb.to_le_bytes());
    }
    Ok(out)
}

/// The fields of `value`, which must be an object with exactly `names`.
fn fields<'a, const N: usize>(value: &'a Value, names: [&str; N], what: &str) -> Result<[&'a Value; N]> {
    let obj: &Map<String, Value> = value.as_object().ok_or_else(|| err(format!("{what}: not an object")))?;
    if obj.len() != N {
        let extra: Vec<&String> = obj.keys().filter(|k| !names.contains(&k.as_str())).collect();
        return Err(err(format!("{what}: expected {N} fields, got {} (unexpected: {extra:?})", obj.len())));
    }
    let mut out = [&Value::Null; N];
    for (slot, name) in out.iter_mut().zip(names) {
        *slot = obj.get(name).ok_or_else(|| err(format!("{what}: missing field {name}")))?;
    }
    Ok(out)
}

fn string<'a>(value: &'a Value, what: &str) -> Result<&'a str> {
    value.as_str().ok_or_else(|| err(format!("{what}: not a string")))
}

fn u64_field(value: &Value, what: &str) -> Result<u64> {
    decimal_u64(string(value, what)?)
}

fn root(value: &Value, what: &str) -> Result<Root> {
    hex_bytes::<32>(string(value, what)?)
}

fn branch(value: &Value, len: usize, what: &str) -> Result<Vec<Root>> {
    let items = value.as_array().ok_or_else(|| err(format!("{what}: not an array")))?;
    if items.len() != len {
        return Err(err(format!("{what}: expected {len} nodes, got {}", items.len())));
    }
    items.iter().map(|v| root(v, what)).collect()
}

fn beacon_header(value: &Value) -> Result<BeaconBlockHeader> {
    let [slot, proposer_index, parent_root, state_root, body_root] =
        fields(value, ["slot", "proposer_index", "parent_root", "state_root", "body_root"], "beacon")?;
    Ok(BeaconBlockHeader {
        slot: u64_field(slot, "slot")?,
        proposer_index: u64_field(proposer_index, "proposer_index")?,
        parent_root: root(parent_root, "parent_root")?,
        state_root: root(state_root, "state_root")?,
        body_root: root(body_root, "body_root")?,
    })
}

const CAPELLA_EXECUTION_FIELDS: [&str; 15] = [
    "parent_hash",
    "fee_recipient",
    "state_root",
    "receipts_root",
    "logs_bloom",
    "prev_randao",
    "block_number",
    "gas_limit",
    "gas_used",
    "timestamp",
    "extra_data",
    "base_fee_per_gas",
    "block_hash",
    "transactions_root",
    "withdrawals_root",
];

fn execution_header(value: &Value, fork: Fork) -> Result<ExecutionPayloadHeader> {
    let (common, blob_gas_used, excess_blob_gas) = if fork >= Fork::Deneb {
        let mut names = [""; 17];
        names[..15].copy_from_slice(&CAPELLA_EXECUTION_FIELDS);
        names[15] = "blob_gas_used";
        names[16] = "excess_blob_gas";
        let f = fields(value, names, "execution")?;
        let mut common = [&Value::Null; 15];
        common.copy_from_slice(&f[..15]);
        (common, u64_field(f[15], "blob_gas_used")?, u64_field(f[16], "excess_blob_gas")?)
    } else {
        (fields(value, CAPELLA_EXECUTION_FIELDS, "execution")?, 0, 0)
    };
    let [parent_hash, fee_recipient, state_root, receipts_root, logs_bloom, prev_randao, block_number, gas_limit, gas_used, timestamp, extra_data, base_fee_per_gas, block_hash, transactions_root, withdrawals_root] =
        common;
    Ok(ExecutionPayloadHeader {
        parent_hash: root(parent_hash, "parent_hash")?,
        fee_recipient: hex_bytes::<20>(string(fee_recipient, "fee_recipient")?)?,
        state_root: root(state_root, "state_root")?,
        receipts_root: root(receipts_root, "receipts_root")?,
        logs_bloom: alloc::boxed::Box::new(hex_bytes::<BYTES_PER_LOGS_BLOOM>(string(logs_bloom, "logs_bloom")?)?),
        prev_randao: root(prev_randao, "prev_randao")?,
        block_number: u64_field(block_number, "block_number")?,
        gas_limit: u64_field(gas_limit, "gas_limit")?,
        gas_used: u64_field(gas_used, "gas_used")?,
        timestamp: u64_field(timestamp, "timestamp")?,
        extra_data: ExtraData::new(hex_vec(string(extra_data, "extra_data")?, 32)?)?,
        base_fee_per_gas: decimal_u256_le(string(base_fee_per_gas, "base_fee_per_gas")?)?,
        block_hash: root(block_hash, "block_hash")?,
        transactions_root: root(transactions_root, "transactions_root")?,
        withdrawals_root: root(withdrawals_root, "withdrawals_root")?,
        blob_gas_used,
        excess_blob_gas,
    })
}

/// A header in `fork`'s form: the beacon header alone where the fork has no
/// execution gindex (before Capella), else with its execution payload
/// header and a branch of the table's length ([`gindices`]).
fn light_client_header(value: &Value, fork: Fork) -> Result<LightClientHeader> {
    let Some(len) = gindices(fork)?.execution_branch_len() else {
        let [beacon] = fields(value, ["beacon"], "header")?;
        return Ok(LightClientHeader { beacon: beacon_header(beacon)?, ..LightClientHeader::empty() });
    };
    let [beacon, execution, execution_branch] = fields(value, ["beacon", "execution", "execution_branch"], "header")?;
    let execution_branch: [Root; EXECUTION_BRANCH_LEN] = branch(execution_branch, len, "execution_branch")?
        .try_into()
        .map_err(|_| err(format!("execution_branch: {len} nodes, where the header holds {EXECUTION_BRANCH_LEN}")))?;
    Ok(LightClientHeader {
        beacon: beacon_header(beacon)?,
        execution: execution_header(execution, fork)?,
        execution_branch,
    })
}

fn sync_committee(value: &Value) -> Result<SyncCommittee> {
    let [pubkeys, aggregate_pubkey] = fields(value, ["pubkeys", "aggregate_pubkey"], "sync_committee")?;
    let keys = pubkeys.as_array().ok_or_else(|| err("pubkeys: not an array"))?;
    if keys.len() != SYNC_COMMITTEE_SIZE {
        return Err(err(format!("pubkeys: expected 512, got {}", keys.len())));
    }
    let keys: Vec<[u8; 48]> = keys.iter().map(|k| hex_bytes::<48>(string(k, "pubkey")?)).collect::<Result<_>>()?;
    SyncCommittee::new(keys, hex_bytes::<48>(string(aggregate_pubkey, "aggregate_pubkey")?)?)
}

fn sync_aggregate(value: &Value) -> Result<SyncAggregate> {
    let [bits, signature] = fields(value, ["sync_committee_bits", "sync_committee_signature"], "sync_aggregate")?;
    Ok(SyncAggregate {
        sync_committee_bits: hex_bytes::<{ SYNC_COMMITTEE_SIZE / 8 }>(string(bits, "sync_committee_bits")?)?,
        sync_committee_signature: hex_bytes::<96>(string(signature, "sync_committee_signature")?)?,
    })
}

/// Splits `{"version", "data"}` and returns the declared fork.
fn envelope(value: &Value) -> Result<(Fork, &Value)> {
    let [version, data] = fields(value, ["version", "data"], "response")?;
    let fork = Fork::from_name(string(version, "version")?)?;
    if fork == Fork::Phase0 {
        return Err(err("no light-client data before altair"));
    }
    Ok((fork, data))
}

fn check_fork(schedule: &ForkSchedule, declared: Fork, slot: u64) -> Result<()> {
    let expected = schedule.fork_at_slot(slot)?;
    if declared != expected {
        return Err(Error::ForkMismatch { declared: declared.name(), expected: expected.name() });
    }
    Ok(())
}

/// A JSON value parsed with every object's keys distinct. serde_json's own
/// `Value` keeps the last of two equal keys, so a server could show one
/// reader one field and this decoder another.
struct UniqueKeys(Value);

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeysVisitor).map(UniqueKeys)
    }
}

struct UniqueKeysVisitor;

impl<'de> Visitor<'de> for UniqueKeysVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> core::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> core::result::Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> core::result::Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> core::result::Result<Value, E> {
        Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, v: &str) -> core::result::Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> core::result::Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> core::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> core::result::Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(UniqueKeys(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> core::result::Result<Value, A::Error> {
        let mut object = Map::new();
        // Keys arrive unescaped, so "slot" and "slot" are the same key.
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate key {key:?}")));
            }
            let UniqueKeys(value) = map.next_value()?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

fn parse_value(json: &str) -> Result<Value> {
    serde_json::from_str::<UniqueKeys>(json).map(|v| v.0).map_err(|e| err(e.to_string()))
}

fn bootstrap_from(value: &Value, schedule: &ForkSchedule) -> Result<LightClientBootstrap> {
    let (fork, data) = envelope(value)?;
    let [header, committee, committee_branch] =
        fields(data, ["header", "current_sync_committee", "current_sync_committee_branch"], "bootstrap")?;
    let header = light_client_header(header, fork)?;
    check_fork(schedule, fork, header.beacon.slot)?;
    let len = gindices(fork)?.current_sync_committee_branch_len();
    Ok(LightClientBootstrap {
        header,
        current_sync_committee: sync_committee(committee)?,
        current_sync_committee_branch: branch(committee_branch, len, "current_sync_committee_branch")?,
    })
}

fn update_from(value: &Value, schedule: &ForkSchedule) -> Result<LightClientUpdate> {
    let (fork, data) = envelope(value)?;
    let [attested, next, next_branch, finalized, finality_branch, aggregate, signature_slot] = fields(
        data,
        [
            "attested_header",
            "next_sync_committee",
            "next_sync_committee_branch",
            "finalized_header",
            "finality_branch",
            "sync_aggregate",
            "signature_slot",
        ],
        "update",
    )?;
    let attested_header = light_client_header(attested, fork)?;
    check_fork(schedule, fork, attested_header.beacon.slot)?;
    let g = gindices(fork)?;
    let (next_len, finality_len) = (g.next_sync_committee_branch_len(), g.finality_branch_len());
    Ok(LightClientUpdate {
        attested_header,
        next_sync_committee: sync_committee(next)?,
        next_sync_committee_branch: branch(next_branch, next_len, "next_sync_committee_branch")?,
        finalized_header: light_client_header(finalized, fork)?,
        finality_branch: branch(finality_branch, finality_len, "finality_branch")?,
        sync_aggregate: sync_aggregate(aggregate)?,
        signature_slot: u64_field(signature_slot, "signature_slot")?,
    })
}

fn finality_update_from(value: &Value, schedule: &ForkSchedule) -> Result<LightClientFinalityUpdate> {
    let (fork, data) = envelope(value)?;
    let [attested, finalized, finality_branch, aggregate, signature_slot] = fields(
        data,
        ["attested_header", "finalized_header", "finality_branch", "sync_aggregate", "signature_slot"],
        "finality_update",
    )?;
    let attested_header = light_client_header(attested, fork)?;
    check_fork(schedule, fork, attested_header.beacon.slot)?;
    let len = gindices(fork)?.finality_branch_len();
    Ok(LightClientFinalityUpdate {
        attested_header,
        finalized_header: light_client_header(finalized, fork)?,
        finality_branch: branch(finality_branch, len, "finality_branch")?,
        sync_aggregate: sync_aggregate(aggregate)?,
        signature_slot: u64_field(signature_slot, "signature_slot")?,
    })
}

/// Decodes a `/eth/v1/beacon/light_client/bootstrap/{block_root}` response.
pub fn parse_bootstrap(json: &str, schedule: &ForkSchedule) -> Result<LightClientBootstrap> {
    bootstrap_from(&parse_value(json)?, schedule)
}

/// Decodes one `{"version", "data"}` light-client update.
pub fn parse_update(json: &str, schedule: &ForkSchedule) -> Result<LightClientUpdate> {
    update_from(&parse_value(json)?, schedule)
}

/// Decodes a `/eth/v1/beacon/light_client/updates` response: an array of
/// `{"version", "data"}` updates.
pub fn parse_updates(json: &str, schedule: &ForkSchedule) -> Result<Vec<LightClientUpdate>> {
    let value = parse_value(json)?;
    let items = value.as_array().ok_or_else(|| err("updates: not an array"))?;
    items.iter().map(|v| update_from(v, schedule)).collect()
}

/// Decodes a `/eth/v1/beacon/light_client/finality_update` response.
pub fn parse_finality_update(json: &str, schedule: &ForkSchedule) -> Result<LightClientFinalityUpdate> {
    finality_update_from(&parse_value(json)?, schedule)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals() {
        assert_eq!(decimal_u64("0").unwrap(), 0);
        assert_eq!(decimal_u64("18446744073709551615").unwrap(), u64::MAX);
        assert!(decimal_u64("18446744073709551616").is_err());
        assert!(decimal_u64("01").is_err());
        assert!(decimal_u64("").is_err());
        assert!(decimal_u64("-1").is_err());
        assert!(decimal_u64("+1").is_err());
        assert!(decimal_u64("1 ").is_err());
    }

    #[test]
    fn uint256() {
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(decimal_u256_le("1").unwrap(), one);
        let v = decimal_u256_le("149625487").unwrap();
        assert_eq!(&v[..4], &149_625_487u32.to_le_bytes());
        assert!(v[4..].iter().all(|b| *b == 0));
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(decimal_u256_le(max).unwrap(), [0xff; 32]);
        let over = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert!(decimal_u256_le(over).is_err());
        // 2^64 crosses a limb.
        let mut two64 = [0u8; 32];
        two64[8] = 1;
        assert_eq!(decimal_u256_le("18446744073709551616").unwrap(), two64);
    }

    #[test]
    fn hex() {
        assert_eq!(hex_bytes::<2>("0xAbcD").unwrap(), [0xab, 0xcd]);
        assert!(hex_bytes::<2>("abcd").is_err());
        assert!(hex_bytes::<2>("0xabc").is_err());
        assert!(hex_bytes::<2>("0xabcdef").is_err());
        assert!(hex_bytes::<2>("0xabcg").is_err());
        assert_eq!(hex_vec("0x", 32).unwrap(), Vec::<u8>::new());
        assert!(hex_vec(&format!("0x{}", "00".repeat(33)), 32).is_err());
    }

    #[test]
    fn strict_fields() {
        let v: Value = serde_json::from_str(r#"{"a":"1","b":"2"}"#).unwrap();
        assert!(fields(&v, ["a", "b"], "t").is_ok());
        assert!(fields(&v, ["a"], "t").is_err());
        assert!(fields(&v, ["a", "c"], "t").is_err());
        assert!(fields(&v, ["a", "b", "c"], "t").is_err());
    }

    #[test]
    fn envelopes() {
        let s = ForkSchedule::mainnet();
        assert_eq!(
            parse_finality_update(r#"{"version":"gloas","data":{}}"#, &s),
            Err(Error::UnknownForkName("gloas".to_string()))
        );
        assert!(parse_finality_update(r#"{"version":"phase0","data":{}}"#, &s).is_err());
        assert!(parse_finality_update(r#"{"data":{}}"#, &s).is_err());
        assert!(parse_finality_update(r#"{"version":"fulu","data":{},"extra":1}"#, &s).is_err());
        assert!(parse_updates(r#"{}"#, &s).is_err());
    }

    fn is_duplicate(r: Result<Value>, key: &str) -> bool {
        matches!(r, Err(Error::Decode(m)) if m.contains(&format!("duplicate key \"{key}\"")))
    }

    #[test]
    fn duplicate_keys() {
        // serde_json's Value would keep the last one; here each is an error,
        // at any depth, whatever the values, and after unescaping.
        assert!(is_duplicate(parse_value(r#"{"a":"1","a":"1"}"#), "a"));
        assert!(is_duplicate(parse_value(r#"{"a":"1","b":"2","a":"3"}"#), "a"));
        assert!(is_duplicate(parse_value(r#"{"x":[{"slot":"1"},{"slot":"1","slot":"2"}]}"#), "slot"));
        assert!(is_duplicate(parse_value(r#"{"slot":"1","slot":"2"}"#), "slot"));
        // Distinct keys, nested values and every JSON type still parse.
        let v = parse_value(r#"{"a":{"a":[1,-2,0.5,true,null,"s"]},"b":{"a":"1"}}"#).unwrap();
        assert_eq!(v["a"]["a"][1], Value::from(-2));
        assert_eq!(v["a"]["a"][4], Value::Null);
        assert_eq!(v["b"]["a"], "1");
        // The envelope's own keys too.
        let s = ForkSchedule::mainnet();
        let r = parse_finality_update(r#"{"version":"gloas","version":"fulu","data":{}}"#, &s);
        assert!(matches!(r, Err(Error::Decode(m)) if m.contains("duplicate key \"version\"")));
        assert!(parse_value(r#"{"a":1} {"a":2}"#).is_err());
    }

    #[test]
    fn pre_altair_slot_is_an_unknown_fork() {
        // An Altair-labelled bootstrap whose header lies in phase 0.
        let json = r#"{"version":"altair","data":{"header":{"beacon":{"slot":"100","proposer_index":"1",
            "parent_root":"0x0000000000000000000000000000000000000000000000000000000000000000",
            "state_root":"0x0000000000000000000000000000000000000000000000000000000000000000",
            "body_root":"0x0000000000000000000000000000000000000000000000000000000000000000"}},
            "current_sync_committee":{},"current_sync_committee_branch":[]}}"#;
        let s = ForkSchedule::mainnet();
        assert_eq!(parse_bootstrap(json, &s), Err(Error::UnknownFork { epoch: 3 }));
    }
}
