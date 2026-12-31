//! Move one field at a time away from its zero value. The fixture and the
//! two length-prefixed digests come from a separate implementation of CE.
//! The first digest checks one chosen example per nonempty body. The
//! second checks the position of every field, including both grant cases.

use super::*;

type Change = (String, usize, J, usize, usize, usize, usize);

fn sample(book: &Registry, ty: &Ty) -> Value {
    match ty {
        Ty::Uint(_) => Value::Uint(19),
        Ty::Int(_) => Value::Int(-1),
        Ty::Bool => Value::Bool(true),
        Ty::BytesN(n) => Value::Bytes(vec![19; usize::from(*n)]),
        Ty::Address => Value::Bytes(vec![19; 20]),
        Ty::Bytes(_) => Value::Bytes(vec![19]),
        Ty::Str(_) => Value::Str("x".into()),
        Ty::List(item, _) | Ty::Set(item, _) => Value::List(vec![sample(book, item)]),
        Ty::Opt(item) => sample(book, item),
        Ty::Struct(name) => Value::Struct(book.fields(name).unwrap().iter().map(|(_, t)| sample(book, t)).collect()),
    }
}

fn record(digest: &mut Sha256, encoded: &[u8]) {
    digest.update(u32::try_from(encoded.len()).unwrap().to_be_bytes());
    digest.update(encoded);
}

#[test]
fn each_change_starts_and_ends_on_the_expected_field() {
    let book = devnet_registry();
    let mut names = BTreeSet::new();
    for (c, v, primary, _, _) in rows() {
        let code = u16::from_str_radix(&c, 16).unwrap();
        if let Some(cases) = book.variant_cases(code, v) {
            names.extend(cases.iter().map(|(_, name)| name.to_string()));
        } else if !book.fields(&format!("{primary}Body")).unwrap().is_empty() {
            names.insert(primary);
        }
    }
    let changes: Vec<Change> = serde_json::from_slice(include_bytes!("changes.json")).unwrap();
    let (mut chosen, mut all) = (Sha256::new(), Sha256::new());
    let mut count = 0;
    for (name, selected, fixture, start, old, new, total) in changes {
        assert!(names.remove(&name), "missing or repeated {name}");
        let ty = body_type(book, &name);
        let Ty::Struct(body) = ty else { unreachable!() };
        let fields = book.fields(body).unwrap();
        assert!(selected < fields.len());
        let base = book.encode_vec(&ty, &book.zero(&ty)).unwrap();
        assert!(base.iter().all(|&b| b == 0));
        let mut pos = 0;
        for (i, (key, t)) in fields.iter().enumerate() {
            let width = book.encode_vec(t, &book.zero(t)).unwrap().len();
            let change = |v: Value| {
                let mut fields = book.zero(&ty);
                let Value::Struct(ref mut parts) = fields else { unreachable!() };
                let fragment = book.encode_vec(t, &v).unwrap();
                parts[i] = v;
                let bytes = book.encode_vec(&ty, &fields).unwrap();
                assert_ne!(bytes, base, "{name}.{key}");
                assert_eq!(&bytes[..pos], &base[..pos]);
                assert_eq!(&bytes[pos..pos + fragment.len()], fragment.as_slice());
                assert_eq!(&bytes[pos + fragment.len()..], &base[pos + width..]);
                assert_eq!(decode(book, body, &bytes).unwrap(), fields, "{name}.{key}");
                (bytes, fragment.len())
            };
            if i == selected {
                let (bytes, changed) = change(value(book, t, &fixture));
                assert_eq!((pos, width, changed, bytes.len()), (start, old, new, total), "{name}.{key}");
                record(&mut chosen, &bytes);
            }
            let (bytes, _) = change(sample(book, t));
            all.update(u32::try_from(pos).unwrap().to_be_bytes());
            record(&mut all, &bytes);
            pos += width;
            count += 1;
        }
        assert_eq!(pos, base.len());
    }
    assert!(names.is_empty(), "untested bodies {names:?}");
    assert_eq!(count, 885);
    assert_eq!(format!("{:x}", chosen.finalize()), "273d2a14f874b301c7baa538e1f59fccc8b501af2e3614ba5e8fef81cd3e578a");
    assert_eq!(format!("{:x}", all.finalize()), "a2cbb86fc8ab36ce47b32aa6f33f7c2fdf55a39c913cac8e36d4c6c0394840dd");
}
