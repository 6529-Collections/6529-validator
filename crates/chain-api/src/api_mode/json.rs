//! JSON both ways from the schema tables: state records decoded through
//! chain-state's family table (the change feed, `/v1/state`), and an
//! operation's body read from JSON through chain-tx's (`/v1/draft`).
//!
//! Integers of at most 32 bits are JSON numbers; wider ones are decimal
//! strings, as wallets take EIP-712 typed data. Bytes, `bytesN` and
//! addresses are `0x` hex. An optional is its inner value, zero meaning
//! absent, as P28 7.6 maps it; a draft may give `null` for it.

use chain_state::records;
use chain_tx::schema::{Registry, Ty, Value};
use serde_json::{json, Map, Value as J};

use node_api::hex::h;

/// A schema value as JSON, under `reg` (chain-tx's for operations,
/// chain-state's for records).
pub fn to_json(reg: &Registry, t: &Ty, v: &Value) -> Option<J> {
    Some(match (t, v) {
        (Ty::Uint(n), Value::Uint(x)) if *n <= 32 => json!(*x as u64),
        (Ty::Uint(_), Value::Uint(x)) => json!(x.to_string()),
        (Ty::Int(n), Value::Int(x)) if *n <= 32 => json!(*x as i64),
        (Ty::Int(_), Value::Int(x)) => json!(x.to_string()),
        (Ty::Bool, Value::Bool(b)) => json!(*b),
        (Ty::Address | Ty::BytesN(_) | Ty::Bytes(_), Value::Bytes(b)) => json!(h(b)),
        (Ty::Str(_), Value::Str(s)) => json!(s),
        (Ty::List(inner, _) | Ty::Set(inner, _), Value::List(items)) => {
            J::Array(items.iter().map(|i| to_json(reg, inner, i)).collect::<Option<Vec<_>>>()?)
        }
        (Ty::Opt(inner), v) => to_json(reg, inner, v)?,
        (Ty::Struct(name), Value::Struct(values)) => J::Object(fields_json(reg, reg.fields(name)?, values)?),
        _ => return None,
    })
}

/// A struct's fields as a JSON object by name.
pub fn fields_json(reg: &Registry, fields: &[(&'static str, Ty)], values: &[Value]) -> Option<Map<String, J>> {
    if fields.len() != values.len() {
        return None;
    }
    let mut m = Map::new();
    for ((n, t), v) in fields.iter().zip(values) {
        m.insert((*n).into(), to_json(reg, t, v)?);
    }
    Some(m)
}

/// A state record, key and value, as JSON: its family's ID and name, its
/// key fields and its value fields (`null` once deleted), and both as hex.
/// A decoded value names its `schemaVersion` above version 1, even when
/// the family starts at version 2. A key of a family the table lacks
/// keeps only the hex.
pub fn record_json(key: &[u8], value: Option<&[u8]>) -> J {
    let fam = chain_state::keys::family_of(key);
    let mut out = Map::new();
    out.insert("family".into(), fam.map_or(J::Null, |f| json!(format!("0x{f:04x}"))));
    out.insert("key".into(), json!(h(key)));
    out.insert("value".into(), value.map_or(J::Null, |v| json!(h(v))));
    let reg = records::registry();
    if let Some(def) = fam.and_then(|f| records::family(f).ok()) {
        out.insert("name".into(), json!(def.name));
        let k = records::decode_key(key).ok().and_then(|(_, f)| fields_json(reg, def.key_fields(), &f));
        out.insert("keyFields".into(), k.map_or(J::Null, J::Object));
        let v = value.and_then(|v| match records::decode_value(def.id, v) {
            Ok(_) if def.is_presence() => Some(Map::new()),
            Ok(f) => fields_json(reg, def.value_fields(), &f),
            Err(_) => {
                let (version, f) = records::decode_value_in(def.id, v).ok()?;
                let (_, _, name) = records::LATER_SCHEMAS.iter().find(|(id, n, _)| (*id, *n) == (def.id, version))?;
                fields_json(reg, reg.fields(name)?, &f)
            }
        });
        let schema = v.as_ref().and(value).and_then(records::schema_version_of);
        out.insert("valueFields".into(), v.map_or(J::Null, J::Object));
        if let Some(version) = schema.filter(|n| *n > records::SCHEMA_VERSION) {
            out.insert("schemaVersion".into(), json!(version));
        }
    }
    J::Object(out)
}

/// The family table as JSON: each family's ID, name, tree, and its key and
/// value fields with their types, so a reader decodes any record of the
/// feed generically.
pub fn families_json() -> J {
    let reg = records::registry();
    let field_list = |fs: &[(&'static str, Ty)]| -> J {
        J::Array(fs.iter().map(|(n, t)| json!({ "name": n, "type": t.eip712_name() })).collect())
    };
    let mut structs = Map::new();
    for name in reg.struct_names() {
        if let Some(fs) = reg.fields(name) {
            structs.insert(name.into(), field_list(fs));
        }
    }
    let fams: Vec<J> = records::families()
        .iter()
        .map(|d| {
            json!({
                "family": format!("0x{:04x}", d.id),
                "name": d.name,
                "tree": match d.class { chain_state::RootClass::App => "app", chain_state::RootClass::Registration => "registration" },
                "keyFields": field_list(d.key_fields()),
                "valueFields": field_list(d.value_fields()),
                "presence": d.is_presence(),
            })
        })
        .collect();
    json!({ "families": fams, "structs": structs })
}

/// A JSON value as a schema value of type `t` under `reg`: what a draft's
/// body takes. Integers as numbers, decimal strings or `0x` hex; bytes as
/// `0x` hex of the exact length a `bytesN` or an address has; a missing
/// or `null` optional is absent (zero).
pub fn from_json(reg: &Registry, t: &Ty, j: &J) -> Result<Value, String> {
    match t {
        Ty::Opt(inner) if j.is_null() => Ok(reg.zero(inner)),
        Ty::Opt(inner) => from_json(reg, inner, j),
        Ty::Uint(bits) => {
            let x = uint_of(j)?;
            if *bits < 128 && x >> bits != 0 {
                return Err(format!("{x} doesn't fit uint{bits}"));
            }
            Ok(Value::Uint(x))
        }
        Ty::Int(bits) => {
            let x = int_of(j)?;
            if *bits < 128 {
                let lim = 1i128 << (bits - 1);
                if x < -lim || x >= lim {
                    return Err(format!("{x} doesn't fit int{bits}"));
                }
            }
            Ok(Value::Int(x))
        }
        Ty::Bool => j.as_bool().map(Value::Bool).ok_or_else(|| "a boolean".to_string()),
        Ty::Address => bytes_of(j, Some(20)).map(Value::Bytes),
        Ty::BytesN(n) => bytes_of(j, Some(usize::from(*n))).map(Value::Bytes),
        Ty::Bytes(max) => {
            let b = bytes_of(j, None)?;
            if b.len() > *max as usize {
                return Err(format!("at most {max} bytes"));
            }
            Ok(Value::Bytes(b))
        }
        Ty::Str(max) => {
            let s = j.as_str().ok_or("a string")?;
            if s.len() > *max as usize {
                return Err(format!("at most {max} bytes"));
            }
            Ok(Value::Str(s.into()))
        }
        Ty::List(inner, max) | Ty::Set(inner, max) => {
            let a = j.as_array().ok_or("a list")?;
            if a.len() > *max as usize {
                return Err(format!("at most {max} items"));
            }
            Ok(Value::List(
                a.iter()
                    .enumerate()
                    .map(|(i, x)| from_json(reg, inner, x).map_err(|e| format!("item {}: {e}", i + 1)))
                    .collect::<Result<_, _>>()?,
            ))
        }
        Ty::Struct(name) => {
            let fields = reg.fields(name).ok_or_else(|| format!("no struct {name}"))?;
            let o = j.as_object().ok_or_else(|| format!("an object for {name}"))?;
            if let Some(extra) = o.keys().find(|k| !fields.iter().any(|(n, _)| n == k)) {
                return Err(format!("{name} has no field {extra}"));
            }
            let mut out = Vec::with_capacity(fields.len());
            for (n, ft) in fields {
                let v = match (o.get(*n), ft) {
                    (Some(x), _) => from_json(reg, ft, x).map_err(|e| format!("{n}: {e}"))?,
                    (None, Ty::Opt(inner)) => reg.zero(inner),
                    (None, _) => return Err(format!("{name} needs {n}")),
                };
                out.push(v);
            }
            Ok(Value::Struct(out))
        }
    }
}

fn uint_of(j: &J) -> Result<u128, String> {
    match j {
        J::Number(n) => n.as_u64().map(u128::from).ok_or_else(|| format!("{n}: not an unsigned integer")),
        J::String(s) => match s.strip_prefix("0x") {
            Some(hex) => u128::from_str_radix(hex, 16).map_err(|_| format!("{s}: not hex")),
            None => s.parse::<u128>().map_err(|_| format!("{s}: not a decimal integer")),
        },
        _ => Err("an integer".into()),
    }
}

fn int_of(j: &J) -> Result<i128, String> {
    match j {
        J::Number(n) => n.as_i64().map(i128::from).ok_or_else(|| format!("{n}: not an integer")),
        J::String(s) => s.parse::<i128>().map_err(|_| format!("{s}: not a decimal integer")),
        _ => Err("an integer".into()),
    }
}

/// `0x` hex; of exactly `len` bytes when given.
pub fn bytes_of(j: &J, len: Option<usize>) -> Result<Vec<u8>, String> {
    let s = j.as_str().ok_or("0x hex")?;
    if !s.starts_with("0x") {
        return Err(format!("{s}: 0x hex"));
    }
    let b = chain_tx::hash::unhex(s).ok_or_else(|| format!("{s}: not hex"))?;
    match len {
        Some(n) if b.len() != n => Err(format!("{s}: {n} bytes")),
        _ => Ok(b),
    }
}

/// `0x` and 40 hex digits.
pub fn address(s: &str) -> Option<[u8; 20]> {
    if !s.starts_with("0x") {
        return None;
    }
    chain_tx::hash::unhex(s)?.try_into().ok()
}

/// `0x` and 64 hex digits.
pub fn word(s: &str) -> Option<[u8; 32]> {
    if !s.starts_with("0x") {
        return None;
    }
    chain_tx::hash::unhex32(s)
}

#[test]
fn a_roster_handover_names_its_initial_schema() {
    use chain_exec::typed::{Record, RosterHandover};
    use chain_state::keys;

    let plan = RosterHandover {
        day: 20_747,
        activation_slot: 2880,
        members_hash: [5; 32],
        weights_hash: [6; 32],
        ..RosterHandover::default()
    };
    let key = keys::roster_handover(plan.day);
    let mut bytes = records::encode_value(RosterHandover::FAMILY, plan.to_fields()).unwrap();
    let row = record_json(&key, Some(&bytes));
    assert_eq!(row["family"], "0x0c29");
    assert_eq!(row["schemaVersion"], 2);
    assert_eq!(row["keyFields"]["day"], plan.day);
    assert_eq!(row["valueFields"]["activationSlot"], "2880");
    assert_eq!(row["valueFields"]["membersHash"], h(&plan.members_hash));
    assert_eq!(row["valueFields"]["weightsHash"], h(&plan.weights_hash));

    bytes[3] = 1;
    for raw in [None, Some(bytes.as_slice())] {
        let row = record_json(&key, raw);
        assert!(row["valueFields"].is_null());
        assert!(row.get("schemaVersion").is_none());
    }
}
