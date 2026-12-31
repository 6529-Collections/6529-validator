//! Rule 19 body types and their canonical bytes. These examples have no
//! signatures. They exercise the codec without claiming any example meets
//! the operation's business rules or can run on a chain.
#![cfg(feature = "test-clock")]

use chain_tx::{
    approvals, codes,
    envelope::SignedTx,
    header::TxHeader,
    ids,
    schema::{devnet_registry, Reader, Registry, Ty, Value},
    versions, Rules,
};
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[path = "body_examples/coverage.rs"]
mod coverage;
#[path = "body_examples/fields.rs"]
mod fields;

// Each row gives the operation, version, primary type and two optional
// examples. A missing example has no test input. Each example pairs its
// ordered fields with the SHA-256 of the struct CE, calculated separately
// from the published field widths and big-endian lengths. Text fields use
// only x at their sample length. Keep uint128 as decimal text so the JSON
// parser never rounds a large amount.
type Example = (J, String);
type Row = (String, u16, String, Option<Example>, Option<Example>);

fn rows() -> Vec<Row> {
    let bytes = include_bytes!("body_examples/rule19.json");
    assert!(bytes.len() <= 128 * 1024);
    serde_json::from_slice(bytes).unwrap()
}

fn structure(book: &Registry, ty: &Ty) -> J {
    match ty {
        Ty::Struct(name) => {
            J::Array(book.fields(name).unwrap().iter().map(|(k, t)| json!([k, structure(book, t)])).collect())
        }
        Ty::Opt(t) => json!({"optional":structure(book,t)}),
        Ty::List(t, n) => json!({"list":structure(book,t),"max":n}),
        Ty::Set(t, n) => json!({"max":n,"set":structure(book,t)}),
        _ => json!(format!("{ty:?}")),
    }
}

fn body_type(book: &Registry, primary: &str) -> Ty {
    let name = format!("{primary}Body");
    Ty::Struct(book.struct_names().find(|n| *n == name).expect("registered body"))
}

#[test]
fn examples_cover_the_published_field_layouts() {
    let book = devnet_registry();
    let released = versions::definition(19).unwrap();
    let mut actual = BTreeSet::new();
    let mut digest = Sha256::new();
    for (c, v, name, ordinary, edge) in rows() {
        let code = u16::from_str_radix(&c, 16).unwrap();
        assert_eq!(format!("{code:04x}"), c);
        assert!(released.runs(code, v));
        assert!(actual.insert((code, v)));
        assert_eq!(book.primary_type(code, v), Some(name.as_str()));
        let layout = structure(book, &body_type(book, &name));
        digest.update(format!("{c}|{v}|{name}|{layout}\n"));
        if let (Some(a), Some(b)) = (&ordinary, &edge) {
            // A body with no fields has only the empty encoding.
            assert_eq!(a.1 == b.1, layout.as_array().unwrap().is_empty(), "{name}");
        }
    }
    // The catalogue gives one record for each named primary body. Forms
    // selected by an inner operation need their own case-specific inputs.
    let expected = released
        .ops
        .iter()
        .copied()
        .filter(|&(c, v)| book.primary_type(c, v).is_some_and(|name| book.fields(&format!("{name}Body")).is_some()))
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 197);
    assert_eq!(format!("{:x}", digest.finalize()), "2a278f2406f6493bb3f8dfa210bc832a3c57f09b9dba784f46c1407a98739566");
}

fn fill(x: &J, n: usize) -> Value {
    let b = u8::try_from(x.as_u64().unwrap()).unwrap();
    assert!((1..=250).contains(&b) && n <= 80);
    Value::Bytes(vec![b; n])
}

fn value(book: &Registry, t: &Ty, x: &J) -> Value {
    match t {
        Ty::Uint(128) => {
            let raw = x.as_str().unwrap();
            let amount = raw.parse::<u128>().unwrap();
            assert_eq!(raw, amount.to_string());
            Value::Uint(amount)
        }
        Ty::Uint(_) => Value::Uint(x.as_u64().unwrap().into()),
        Ty::Int(_) => Value::Int(x.as_i64().unwrap().into()),
        Ty::Bool => Value::Bool(x.as_bool().unwrap()),
        Ty::Address => fill(x, 20),
        Ty::BytesN(n) => fill(x, usize::from(*n)),
        Ty::Bytes(max) => {
            let parts = x.as_array().unwrap();
            assert_eq!(parts.len(), 2);
            let n = u32::try_from(parts[0].as_u64().unwrap()).unwrap();
            assert!(n <= *max && n <= 80);
            fill(&parts[1], n as usize)
        }
        Ty::Str(max) => {
            let s = x.as_str().unwrap();
            assert!(s.len() <= *max as usize && s.bytes().all(|b| b == b'x'));
            Value::Str(s.into())
        }
        Ty::Opt(inner) if x.is_null() => book.zero(inner),
        Ty::Opt(inner) => value(book, inner, x),
        Ty::List(inner, max) | Ty::Set(inner, max) => {
            let items = x.as_array().unwrap();
            let bound = if matches!(t, Ty::Set(..)) { 1 } else { 2 };
            assert!(items.len() <= (*max as usize).min(bound));
            Value::List(items.iter().map(|v| value(book, inner, v)).collect())
        }
        Ty::Struct(name) => {
            let fields = book.fields(name).unwrap();
            let items = x.as_array().unwrap();
            assert_eq!(fields.len(), items.len(), "{name}");
            Value::Struct(fields.iter().zip(items).map(|((_, ty), v)| value(book, ty, v)).collect())
        }
    }
}

fn decode(book: &Registry, name: &str, bytes: &[u8]) -> Result<Value, u16> {
    let mut input = Reader::new(bytes);
    let payload = book.decode_body(name, &mut input).map_err(|e| e.code)?;
    input.finish()?;
    Ok(payload)
}

fn releases() -> Vec<Rules> {
    let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    let mut rows = Vec::new();
    for version in 1..=19 {
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        if let Some(params) = versions::entry_params(version) {
            rules.apply_params(&params).unwrap();
        }
        rows.push(rules.clone());
    }
    rows
}

// Exercise the version selector using an empty header and no signatures.
// Step 1 checks the form and calendar. The separate admission and signing
// checks are outside this test.
fn envelope(rules: &Rules, code: u16, v: u16, name: &str, wrapped: &Value, wire: &[u8]) -> u16 {
    let sample = SignedTx {
        network_id: rules.network_id,
        header: TxHeader { rule_version: rules.version, ..Default::default() },
        op_type: code,
        op_version: v,
        body: wrapped.clone(),
        signatures: vec![],
    };
    assert_eq!(sample.primary_type(), Some(name));
    assert_eq!(sample.body_bytes().unwrap(), wire, "{name}");
    let unsigned = sample.encode().unwrap();
    let result = SignedTx::decode_admitted(&unsigned, rules);
    // The catalogue defines this body while proof submission is closed.
    if code == approvals::APPROVAL_PROVE {
        assert!(!approvals::prove_open(rules));
        assert_eq!(result, Err(codes::Reject::new(codes::UNKNOWN_VERSION)));
        return codes::UNKNOWN_VERSION;
    }
    let read = result.unwrap_or_else(|e| panic!("rule {} {name} {e:?}", rules.version));
    assert_eq!(read, sample);
    assert_eq!(read.body_bytes().unwrap(), wire);
    assert_eq!(read.encode().unwrap(), unsigned);
    codes::OK
}

#[test]
fn body_examples_decode_and_reencode_exactly() {
    let book = devnet_registry();
    let rules = releases();
    let mut count = 0;
    for (c, v, name, everyday, edge) in rows() {
        let code = u16::from_str_radix(&c, 16).unwrap();
        let ty = body_type(book, &name);
        let Ty::Struct(body) = ty else { unreachable!() };
        for (label, example) in [("everyday", everyday), ("edge", edge)] {
            let Some((fields, digest)) = example else { continue };
            let payload = value(book, &ty, &fields);
            let bytes = book.encode_vec(&ty, &payload).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(&bytes)), digest, "{name} {label}");
            let decoded = decode(book, body, &bytes).unwrap();
            assert_eq!(decoded, payload);
            assert_eq!(book.encode_vec(&ty, &decoded).unwrap(), bytes);
            let mut longer = bytes.clone();
            longer.push(0);
            assert!(decode(book, body, &longer).is_err());
            if !bytes.is_empty() {
                assert!(decode(book, body, &bytes[..bytes.len() - 1]).is_err());
            }
            // The first registered case supplies the payload for a variant.
            // Only its enclosing wire form includes the two-byte case tag.
            let mut wire = Vec::new();
            let wrapped = match book.variant_cases(code, v) {
                Some(cases) => {
                    let (tag, primary) = cases[0];
                    assert_eq!(primary, name);
                    wire.extend_from_slice(&tag.to_be_bytes());
                    Value::Struct(vec![Value::Uint(tag.into()), payload])
                }
                None => payload,
            };
            wire.extend_from_slice(&bytes);
            let mut versions = Vec::new();
            let mut status = None;
            for r in rules.iter().filter(|r| r.runs(code, v)) {
                status = Some(envelope(r, code, v, &name, &wrapped, &wire));
                versions.push(r.version);
            }
            assert_eq!(versions.last(), Some(&19));
            println!("BODY|{c}|{v}|{label}|{}|{digest}|{:04x}|{versions:?}", bytes.len(), status.unwrap());
            count += 1;
        }
    }
    assert_eq!(count, 380);
}
