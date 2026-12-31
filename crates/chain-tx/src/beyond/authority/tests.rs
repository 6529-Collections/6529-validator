use super::*;
use crate::schema::Value::{List, Struct, Uint};

fn shape(kind: u8, time: u64, item: B32, nonce: u64, end: u64, indices: &[u8]) -> Value {
    let approvals = indices
        .iter()
        .map(|i| Struct(vec![Uint((*i).into()), Value::b32(&[1; 32]), Value::b32(&[2; 32]), Uint(27)]))
        .collect();
    Struct(vec![
        Uint(kind.into()),
        Uint(time.into()),
        Value::b32(&item),
        Uint(nonce.into()),
        Uint(end.into()),
        List(approvals),
    ])
}

#[test]
fn signatures_are_fixed_width_and_members_increase() {
    let reg = crate::schema::devnet_registry();
    let ty = Ty::Struct("NftAuth");
    assert_eq!(reg.encode_vec(&ty, &empty()).unwrap(), vec![0; 61]);
    for n in [0, 1, 16, 32] {
        let a = shape(2, 0, ZERO32, 4, 90, &(0..n).collect::<Vec<_>>());
        check_auth(&a, 7).unwrap();
        let ce = reg.encode_vec(&ty, &a).unwrap();
        assert_eq!(ce.len(), 61 + 66 * n as usize);
        for (i, approval) in ce[61..].chunks_exact(66).enumerate() {
            assert_eq!(approval[0], i as u8);
            assert_eq!(&approval[1..33], &[1; 32]);
            assert_eq!(&approval[33..65], &[2; 32]);
            assert_eq!(approval[65], 27);
        }
        let mut r = crate::schema::Reader::new(&ce);
        assert_eq!(reg.decode(&ty, &mut r), Ok(a));
        r.finish().unwrap();
    }
    for indices in [[1, 1], [2, 1]] {
        let a = shape(2, 0, ZERO32, 4, 90, &indices);
        assert_eq!(check_auth(&a, 7), Err(Reject::field(codes::FIELD_RULE, 7, 0)));
    }
    let oversized = shape(2, 0, ZERO32, 4, 90, &(0..33).collect::<Vec<_>>());
    assert_eq!(check_auth(&oversized, 7), Err(Reject::field(codes::FIELD_BOUND, 7, 0)));
    let mut ce = reg.encode_vec(&ty, &empty()).unwrap();
    ce[60] = 33;
    assert_eq!(reg.decode(&ty, &mut crate::schema::Reader::new(&ce)), Err(codes::FIELD_BOUND));
}

#[test]
fn kind_selects_every_used_field() {
    for a in [
        empty(),
        shape(2, 0, ZERO32, 9, 1, &[]),
        shape(3, 5, [1; 32], 0, 1, &[]),
        shape(5, 0, [1; 32], 0, 1, &[]),
        shape(9, 1, ZERO32, 0, 0, &[]),
    ] {
        check_auth(&a, 5).unwrap();
    }
    for k in [1, 4, 6, 7, 8, 10, 255] {
        assert_eq!(check_auth(&shape(k, 0, ZERO32, 0, 0, &[]), 5), Err(Reject::field(codes::BAD_ENUM, 5, 0)));
    }
    for a in [
        shape(0, 1, ZERO32, 0, 0, &[]),
        shape(0, 0, [1; 32], 0, 0, &[]),
        shape(0, 0, ZERO32, 1, 0, &[]),
        shape(0, 0, ZERO32, 0, 1, &[]),
        shape(0, 0, ZERO32, 0, 0, &[0]),
        shape(2, 0, ZERO32, 0, 0, &[]),
        shape(2, 1, ZERO32, 0, 1, &[]),
        shape(2, 0, [1; 32], 0, 1, &[]),
        shape(3, 1, [1; 32], 1, 0, &[]),
        shape(3, 1, [1; 32], 1, 1, &[2]),
        shape(5, 1, [1; 32], 1, 1, &[]),
        shape(5, 0, [1; 32], 1, 0, &[]),
        shape(9, 1, [1; 32], 0, 0, &[]),
        shape(9, 1, ZERO32, 1, 0, &[]),
        shape(9, 1, ZERO32, 0, 1, &[]),
        shape(9, 1, ZERO32, 0, 0, &[1]),
    ] {
        assert_eq!(check_auth(&a, 5), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
    }
}

#[test]
fn acts_bind_the_signed_version_and_the_empty_authority_encoding() {
    let reg = extended_work_registry();
    for (op, v, name, field) in [(0x1408, 2, "NftMint2", 7), (0x1411, 3, "ClassAdd3", 59), (0x1431, 2, "StateFire2", 9)]
    {
        assert_eq!(version(op), v);
        assert_eq!(reg.primary_type(op, v), Some(name));
        let ty = &reg.fields(name).unwrap()[1].1;
        let body = reg.zero(ty);
        assert_ne!(act_hash(&[1; 32], op, v, 1, &body, field).unwrap(), ZERO32);
        assert!(act_hash(&[1; 32], op, 1, 1, &body, field).is_err());
        assert!(act_hash(&[1; 32], op, v, 1, &body, field - 1).is_err());
    }
    let work = [0x41; 32];
    let recipient = [0x51; 32];
    let mint = |who: B32, a: Value| {
        Struct(vec![
            Value::b32(&work),
            Uint(1),
            List(vec![Struct(vec![Uint(2), Value::b32(&who), Uint(3)])]),
            Uint(0),
            Uint(0),
            Uint(0),
            a,
        ])
    };
    let mut raw = work.to_vec();
    raw.push(1);
    raw.extend(1u32.to_be_bytes());
    raw.push(2);
    raw.extend(recipient);
    raw.extend(3u64.to_be_bytes());
    raw.extend(0u128.to_be_bytes());
    raw.extend(0u64.to_be_bytes());
    raw.extend(0u32.to_be_bytes());
    raw.extend([0; 61]);
    let expected = Abi::tagged("6529.NftAct.v1")
        .bytes32(&work)
        .uint(0x1408)
        .uint(2)
        .uint(1)
        .bytes32(&keccak256(&raw))
        .uint(12)
        .uint(90)
        .hash();
    let act = |p, who, a| act_hash(&work, 0x1408, 2, p, &mint(who, a), 7).unwrap();
    let set = shape(2, 0, ZERO32, 12, 90, &[0, 1]);
    assert_eq!(act(1, recipient, set.clone()), expected);
    assert_eq!(act(1, recipient, shape(3, 44, [1; 32], 12, 90, &[])), expected);
    assert_ne!(act(2, recipient, set.clone()), expected);
    assert_ne!(act(1, [0x52; 32], set), expected);
    assert_ne!(act(1, recipient, shape(2, 0, ZERO32, 13, 90, &[])), expected);
    assert_ne!(act(1, recipient, shape(2, 0, ZERO32, 12, 91, &[])), expected);
}

#[cfg(feature = "test-clock")]
fn declaration(party: PartyIn, holder: u8) -> Vec<Value> {
    use crate::nft_ops as n;
    let mut address = [0; 32];
    address[12..].copy_from_slice(&[7; 20]);
    let share = || n::Share { recipient_kind: n::recipient::ADDRESS, recipient: address, bps: 10000 };
    let mut fields = n::WorkCreate {
        creators: vec![[1; 32]],
        content_root: [2; 32],
        manifest_hash: [3; 32],
        storage_grade: 3,
        mutability: 1,
        has_controller: 1,
        conservation_tier: n::tier::CONSERVATION_WAIVED,
        rights: n::Rights { basis: 1, ..Default::default() },
        delay_days: 7,
        primary_split: vec![share()],
        resale_split: vec![share()],
        ..Default::default()
    }
    .to_fields();
    fields[11] = List(vec![Struct(vec![Uint(1), Uint(holder.into()), Uint(0), Uint(1)])]);
    fields.extend([Uint(1), Uint(0x03ff), List(vec![Struct(party.to_fields())])]);
    fields
}

#[cfg(feature = "test-clock")]
#[test]
fn declarations_require_exact_party_parameters_and_compatible_powers() {
    let rules = crate::actions::rules(&crate::rules::Rules::v1(crate::actions::NET));
    let base = PartyIn { kind: 2, reference: [1; 32], ..Default::default() };
    let check = |fields| decode_work(&Struct(fields), &rules);
    let fields = declaration(base.clone(), 5);
    let good = check(fields.clone()).unwrap();
    assert!(good.has_terms());
    assert_eq!(good.parties.as_slice(), std::slice::from_ref(&base));
    assert_eq!(good.party_indices, [1]);
    for holder in [1, 2, 3, 4, 6, 7, 8, 9] {
        assert!(check(declaration(base.clone(), holder)).is_err());
    }
    for bad in [
        PartyIn { reference: ZERO32, ..base.clone() },
        PartyIn { flags: 2, ..base.clone() },
        PartyIn { serial: 1, ..base.clone() },
        PartyIn { min_score: 1, ..base.clone() },
        PartyIn { a: 1, ..base.clone() },
        PartyIn { b: 1, ..base.clone() },
        PartyIn { ms: 1, ..base.clone() },
        PartyIn { class_index: 1, ..base.clone() },
    ] {
        assert_eq!(check(declaration(bad, 5)), Err(Reject::field(codes::FIELD_RULE, 20, 1)));
    }
    for (i, v) in [
        (17, Uint(9)),
        (18, Uint(1 << 14)),
        (18, Uint(0)),
        (19, List(vec![])),
        (19, List(vec![Struct(base.to_fields()); 9])),
    ] {
        let mut bad = fields.clone();
        bad[i] = v;
        assert!(check(bad).is_err());
    }
    for (p, holder) in [
        (PartyIn { kind: 1, flags: 1, ..base.clone() }, 9),
        (PartyIn { kind: 5, class_index: 1, a: 5001, b: 10000, ms: 1, ..Default::default() }, 8),
        (PartyIn { kind: 6, class_index: 1, serial: 1, ..Default::default() }, 6),
    ] {
        assert!(check(declaration(p, holder)).is_ok());
    }
}

#[cfg(feature = "test-clock")]
#[test]
fn only_decisions_with_positive_rank_and_score_can_hold_a_power() {
    let rules = crate::actions::rules(&crate::rules::Rules::v1(crate::actions::NET));
    let check = |p| decode_work(&Struct(declaration(p, 3)), &rules);
    let party = PartyIn { kind: 3, flags: 1, reference: [7; 32], a: 1, min_score: 1, ..Default::default() };
    check(party.clone()).unwrap();
    check(PartyIn { a: 16, min_score: i64::MAX, ..party.clone() }).unwrap();
    for bad in [
        PartyIn { a: 0, ..party.clone() },
        PartyIn { a: 17, ..party.clone() },
        PartyIn { b: 1, ..party.clone() },
        PartyIn { min_score: 0, ..party.clone() },
        PartyIn { min_score: -1, ..party.clone() },
        PartyIn { reference: ZERO32, ..party.clone() },
        PartyIn { flags: 2, ..party },
    ] {
        assert_eq!(check(bad), Err(Reject::field(codes::FIELD_RULE, 20, 1)));
    }
}

#[test]
fn signed_authorities_always_use_the_concrete_registered_version() {
    let reg = extended_work_registry();
    for (op, v) in crate::beyond::DIRECT.iter().map(|&op| (op, 1)).chain(crate::beyond::VERSIONS.iter().copied()) {
        let name = reg.primary_type(op, v).unwrap();
        let body_ty = &reg.fields(name).unwrap()[1].1;
        let Ty::Struct(body_name) = body_ty else { panic!("missing body on {name}") };
        for (i, (_, ty)) in reg.fields(body_name).unwrap().iter().enumerate() {
            if matches!(ty, Ty::Struct("NftAuth")) {
                assert_eq!(version(op), v, "{name}");
                let body = reg.zero(body_ty);
                let hash = act_hash(&[1; 32], op, v, 1, &body, (i + 1) as u32).unwrap();
                assert_ne!(hash, ZERO32, "{name}");
            }
        }
    }
}

#[test]
fn power_changes_preserve_preexisting_fields_and_prices() {
    for (op, field) in [(0x1406, 5), (0x140b, 7), (0x1437, 13)] {
        let f = office::fields(op).unwrap();
        assert_eq!(f.len(), field);
        assert!(matches!(f.last(), Some(("auth", Ty::Struct("NftAuth")))));
        let (work, bytes) = office::bounds(op).unwrap();
        assert!(work > 0 && bytes >= 176);
    }
}
