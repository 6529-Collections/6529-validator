//! Check additional body examples and the empty and populated forms of
//! every list, set and optional, including fields inside a list item.
//! Hand-written examples live in their own file so their coverage is clear.
use super::*;
use std::collections::BTreeMap;

type Seen = BTreeMap<(&'static str, String), BTreeSet<bool>>;

fn observe(book: &Registry, ty: &Ty, x: &Value, path: &str, seen: &mut Seen) {
    match ty {
        Ty::Struct(name) => {
            let fields = book.fields(name).unwrap();
            let values = x.as_struct().unwrap();
            assert_eq!(fields.len(), values.len());
            for ((key, child), v) in fields.iter().zip(values) {
                observe(book, child, v, &format!("{path}.{key}"), seen);
            }
        }
        Ty::Opt(inner) => {
            // Numeric zero and empty byte strings are absent in CE.
            let present = !book.is_zero(inner, x);
            seen.entry(("optional", path.into())).or_default().insert(present);
            if present {
                observe(book, inner, x, &format!("{path}[]"), seen);
            }
        }
        Ty::List(inner, _) | Ty::Set(inner, _) => {
            let kind = if matches!(ty, Ty::List(..)) { "list" } else { "set" };
            let items = x.as_list().unwrap();
            seen.entry((kind, path.into())).or_default().insert(!items.is_empty());
            for item in items {
                observe(book, inner, item, &format!("{path}[]"), seen);
            }
        }
        _ => {}
    }
}

fn round_trip(rules: &[Rules], pair: (u16, u16), name: &str, payload: &Value, digest: &str) -> (usize, Vec<u32>) {
    let book = devnet_registry();
    let ty = body_type(book, name);
    let Ty::Struct(body) = ty else { unreachable!() };
    let bytes = book.encode_vec(&ty, payload).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), digest, "{name}");
    let mut reader = Reader::new(&bytes);
    let read = book.decode(&ty, &mut reader).unwrap();
    reader.finish().unwrap();
    assert_eq!(&read, payload);
    assert_eq!(decode(book, body, &bytes).unwrap(), read);
    assert_eq!(book.encode_vec(&ty, &read).unwrap(), bytes);
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(decode(book, body, &extra).is_err());
    if !bytes.is_empty() {
        assert!(decode(book, body, &bytes[..bytes.len() - 1]).is_err());
    }

    let (code, v) = pair;
    let mut wire = Vec::new();
    let wrapped = if let Some(cases) = book.variant_cases(code, v) {
        let (tag, primary) = cases[0];
        assert_eq!(primary, name);
        wire.extend_from_slice(&tag.to_be_bytes());
        Value::Struct(vec![Value::Uint(tag.into()), read])
    } else {
        read
    };
    wire.extend_from_slice(&bytes);
    let mut tested = Vec::new();
    for r in rules.iter().filter(|r| r.runs(code, v)) {
        assert_eq!(envelope(r, code, v, name, &wrapped, &wire), codes::OK);
        tested.push(r.version);
    }
    assert_eq!(tested.last(), Some(&19));
    (bytes.len(), tested)
}

fn inputs(bytes: &[u8]) -> Vec<Row> {
    assert!(bytes.len() <= 32 * 1024);
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn empty_and_populated_fields_across_body_types() {
    let book = devnet_registry();
    let rules = releases();
    let mut seen = Seen::new();
    let mut covered = BTreeSet::new();
    let groups = [
        ("base", rows(), (380, 194, 65)),
        ("collections", inputs(include_bytes!("collections.json")), (122, 196, 99)),
        ("handwritten", inputs(include_bytes!("handwritten.json")), (8, 197, 102)),
    ];
    for (source, rows, expected) in groups {
        let mut checked = 0;
        let mut pairs = BTreeSet::new();
        for (c, v, name, everyday, edge) in rows {
            let code = u16::from_str_radix(&c, 16).unwrap();
            assert!(pairs.insert((code, v)));
            assert_eq!(book.primary_type(code, v), Some(name.as_str()));
            let ty = body_type(book, &name);
            for (label, input) in [("everyday", everyday), ("edge", edge)] {
                let Some((fields, digest)) = input else { continue };
                let payload = value(book, &ty, &fields);
                if source != "base" {
                    let (len, versions) = round_trip(&rules, (code, v), &name, &payload, &digest);
                    println!("EXTRA|{source}|{c}|{v}|{label}|{len}|{digest}|{versions:?}");
                }
                observe(book, &ty, &payload, &format!("{c}.{v}"), &mut seen);
                covered.insert((code, v));
                checked += 1;
            }
        }
        let both = seen.values().filter(|states| states.len() == 2).count();
        assert_eq!((checked, covered.len(), both), expected, "{source}");
    }
    assert_eq!(seen.len(), 102);
    for ((kind, path), states) in seen {
        assert_eq!(states, BTreeSet::from([false, true]), "{kind} {path}");
        println!("COVER|{kind}|{path}");
    }
}
