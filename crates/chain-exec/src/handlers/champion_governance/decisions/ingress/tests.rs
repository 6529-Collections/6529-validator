//! Public fixtures exercise canonical shape only. No fixture endorsement
//! below is valid authorization or passed to a live signer.
use super::*;

fn key(next: bool) -> (Value, p61::Statement, B32) {
    let s = p61::vectors::sample(next);
    let id = s.source().unwrap();
    let mut raw = s.encode();
    assert_eq!(raw.len(), 975);
    raw.extend(vec![1; if next { 224 } else { 112 }]);
    let body = Value::Struct(vec![
        Value::b32(&s.champion),
        Value::Uint(s.term.into()),
        Value::Uint(s.revision.into()),
        Value::Uint(s.day.into()),
        Value::b32(&s.key_id),
        Value::b32(&s.round1s),
        Value::b32(&id),
        Value::Bytes(raw),
    ]);
    (body, s, id)
}

fn act_row(amount: u128) -> Value {
    Value::Struct(vec![
        Value::b32(&[2; 32]),
        Value::Uint(1),
        Value::Uint(45),
        Value::Uint(3),
        Value::Uint(1),
        Value::b32(&[17; 32]),
        Value::Uint(amount),
        Value::b32(&[29; 32]),
        Value::b32(&[21; 32]),
        Value::b32(&[22; 32]),
        Value::Uint(1000),
        Value::Uint(0),
        Value::Uint(1),
        Value::Uint(2),
        Value::Bytes(vec![8; 64]),
        Value::Bytes(vec![9; 64]),
    ])
}

const SOURCE: B32 = [31; 32];

fn packet(n: usize, len: usize) -> Value {
    Value::Struct(vec![
        Value::b32(&SOURCE),
        Value::List((1..=n).map(|i| act_row(i as u128)).collect()),
        Value::Bytes(vec![1; 8]),
        Value::Bytes(vec![2; 96]),
        Value::Bytes(vec![3; len]),
    ])
}

#[test]
fn both_schema_versions_remain_distinct_and_nested_calls_have_no_position() {
    assert_eq!(verdict_fields(), lifecycle::fields(lifecycle::ACT));
    assert_eq!(verdict_fields().unwrap().len(), 16);
    for (op, n) in [(wire::RESHARE, 8), (lifecycle::ACT, 5)] {
        assert_eq!(fields(op).unwrap().len(), n);
        assert!(routing(op, 2, 0, op).is_ok());
        for (code, version, ordinal) in [(op, 1, 0), (op, 3, 0), (op, 2, 1), (wire::VOTE, 2, 0)] {
            assert!(routing(code, version, ordinal, op).is_err());
        }
    }
    assert!(fields(wire::VOTE).is_none());
}

#[test]
fn appointment_binds_legacy_columns_and_current_or_renewal_statement() {
    for next in [false, true] {
        let (body, s, source) = key(next);
        let raw = appointment_wire(&body, &source).unwrap();
        assert_eq!(p61::prefix(&raw).unwrap(), s);
        assert_eq!(raw.len(), if next { 1_199 } else { 1_087 });
        assert_eq!(body_size(&body, wire::RESHARE).unwrap(), 144 + raw.len());
        assert!(appointment_wire(&body, &ZERO32).is_err());
        let fields = body.as_struct().unwrap();
        assert!(wire::reshare(&Value::Struct(fields[..6].to_vec())).is_ok());
        for n in 0..fields.len() {
            assert!(appointment_wire(&Value::Struct(fields[..n].to_vec()), &source).is_err());
            let mut bad = fields.to_vec();
            match &mut bad[n] {
                Value::Uint(i) => *i += 1,
                Value::Bytes(data) => data[0] ^= 1,
                _ => unreachable!(),
            }
            assert!(appointment_wire(&Value::Struct(bad), &source).is_err());
        }
        let mut longer = fields.to_vec();
        let Value::Bytes(extra) = &mut longer[7] else { unreachable!() };
        extra.push(0);
        assert!(appointment_wire(&Value::Struct(longer), &source).is_err());
    }
}

#[test]
fn every_carried_payment_is_strict_and_has_the_same_subject() {
    for n in 1..=8 {
        let body = packet(n, 170);
        let parsed = input(&body, &SOURCE).unwrap();
        let (id, version, rows) = parse_verdicts(parsed.verdicts).unwrap();
        assert_eq!((id, version, rows.len()), ([2; 32], 1, n));
        assert_eq!(body_size(&body, lifecycle::ACT).unwrap(), 152 + 344 * n + 170);
        assert_eq!(rows.last().unwrap().act.amount, n as u128);
    }
    let row = act_row(1);
    assert!(parse_verdicts(&[row.clone(), row.clone()]).is_err());
    for index in [0, 1, 2, 3, 4, 7, 8, 9, 10, 12, 13, 14, 15] {
        let mut other = act_row(2).as_struct().unwrap().to_vec();
        match &mut other[index] {
            Value::Uint(n) => *n += if index == 12 || index == 13 { 65_536 } else { 1 },
            Value::Bytes(b) if index >= 14 => b.fill(0),
            Value::Bytes(b) => b[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(parse_verdicts(&[row.clone(), Value::Struct(other)]).is_err(), "field {index}");
    }
}

#[test]
fn packet_bounds_are_compositional_and_an_excessive_combination_still_fails() {
    for (n, bytes) in [(0, 170), (9, 170), (1, 169), (1, MAX_ACTION + 1)] {
        assert!(input(&packet(n, bytes), &SOURCE).is_err());
    }
    let body = packet(8, MAX_ACTION);
    assert_eq!(body_size(&body, lifecycle::ACT).unwrap(), 6_237);
    let size = body_size(&body, lifecycle::ACT).unwrap();
    assert!(check_size(size, size + 1, 4_096).is_err());
    assert!(check_size(3_074, 4_097, 4_096).is_err());
    assert!(check_size(3_074, 4_096, 4_096).is_ok());
    assert!(check_size(3_074, 3_074, 4_096).is_err());
    assert!(input(&body, &[6; 32]).is_err());
    let fields = body.as_struct().unwrap();
    for (index, n, value) in [(2, 0, 1), (2, 17, 1), (2, 1, 0), (3, 95, 1), (3, 97, 1), (3, 96, 0)] {
        let mut bad = fields.to_vec();
        bad[index] = Value::Bytes(vec![value; n]);
        assert!(input(&Value::Struct(bad), &SOURCE).is_err());
    }
    for n in 0..fields.len() {
        assert!(input(&Value::Struct(fields[..n].to_vec()), &SOURCE).is_err());
    }
    let mut trailing = fields.to_vec();
    trailing.push(Value::Bool(false));
    assert!(input(&Value::Struct(trailing), &SOURCE).is_err());
}

mod ce;
