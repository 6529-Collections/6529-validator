//! Signed key installation and renewal. The relay signs all eight
//! fields. The executor verifies the independent committee statements
//! against the selected history before making any reservation.
use super::*;

pub const VERSION: u16 = 3;
pub const FORM: (u16, u16) = (RESHARE, VERSION);
pub const PRIMARY: &str = "KeyCommitteeReshare3";
pub(crate) const STATEMENT: usize = 911;
const SIGNATURE: usize = 96;
pub const MAX_APPROVAL: usize = STATEMENT + 2 * (16 + SIGNATURE);

/// Upper bound for newly drawn joint committees. Encoding still accepts
/// historical holder widths. The verifier requires exact lengths for
/// the two independently authenticated holder sets.
pub const fn joint_approval_max(term: u32) -> usize {
    let width = crate::champion_keys::JOINT_SEATS.div_ceil(8);
    let roles = if term == 0 { 1 } else { 2 };
    STATEMENT + roles * (width + SIGNATURE)
}

pub fn fields() -> Fields {
    let mut columns = super::fields(RESHARE).expect("fixed rotation columns");
    columns.extend([("source", Ty::BytesN(32)), ("approval", Ty::Bytes(MAX_APPROVAL as u32))]);
    columns
}

pub(crate) fn shape(body: &Value) -> Result<Reshare, Reject> {
    let row = body.as_struct().ok_or_else(|| Reject::new(codes::MALFORMED))?;
    let [_, _, _, _, _, _, source, approval] = row else {
        return Err(Reject::new(codes::MALFORMED));
    };
    let data = reshare(&Value::Struct(row[..6].to_vec()))?;
    if source.as_b32().is_none_or(|id| id == ZERO32) {
        return Err(Reject::field(codes::FIELD_RULE, 7, 0));
    }
    let raw = approval.as_bytes().ok_or_else(|| Reject::field(codes::MALFORMED, 8, 0))?;
    let copies = if data.term == 0 { 1 } else { 2 };
    let min = STATEMENT + copies * (1 + SIGNATURE);
    let max = STATEMENT + copies * (16 + SIGNATURE);
    if !(min..=max).contains(&raw.len()) || raw[0] != VERSION as u8 {
        return Err(Reject::field(codes::MALFORMED, 8, 0));
    }
    Ok(data)
}

pub fn check(body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if rules.version != h.rule_version || !rules.accepts_op(RESHARE, VERSION) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    shape(body)?;
    if h.tip_per_ru != 0 || h.max_fee == 0 || h.max_work == 0 || h.max_work > rules.max_tx_work {
        return Err(Reject::new(codes::FIELD_RULE));
    }
    let row = body.as_struct().ok_or_else(|| Reject::new(codes::MALFORMED))?;
    super::check(RESHARE, &Value::Struct(row[..6].to_vec()), h, rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        devnet::Body,
        ops::Op,
        schema::{self, Reader},
    };

    fn sample(term: u32, length: usize) -> Value {
        let mut bytes = vec![1; length];
        if !bytes.is_empty() {
            bytes[0] = VERSION as u8;
        }
        Value::Struct(vec![
            Value::b32(&[1; 32]),
            Value::Uint(term.into()),
            Value::Uint(u128::from(term) + 1),
            Value::Uint(7),
            Value::b32(&[3; 32]),
            Value::b32(&[4; 32]),
            Value::b32(&[5; 32]),
            Value::Bytes(bytes),
        ])
    }

    #[test]
    fn rotation_registry_is_typed_versioned_and_bounded() {
        assert_eq!(joint_approval_max(0), 1011);
        assert_eq!(joint_approval_max(1), 1111);
        assert_eq!(joint_approval_max(u32::MAX), 1111);
        assert_eq!(MAX_APPROVAL, 1135);
        let reg = schema::rotation_registry();
        for v in [0, 1, 2, 3, 4, u16::MAX] {
            assert_eq!(reg.primary_type(RESHARE, v), (v == VERSION).then_some(PRIMARY));
        }
        assert_eq!(schema::registry().primary_type(RESHARE, VERSION), None);
        assert_eq!(schema::devnet_registry().primary_type(RESHARE, VERSION), None);
        assert_eq!(schema::devnet_registry().primary_type(RESHARE, 1), Some("KeyCommitteeReshare"));
        assert_eq!(reg.fields("KeyCommitteeReshare3Body").unwrap(), &fields());
        let ty = Ty::Struct("KeyCommitteeReshare3Body");
        for (term, min, max) in [(0, 1008, 1023), (1, 1105, 1135), (2, 1105, 1135)] {
            for n in 0..=MAX_APPROVAL + 1 {
                let body = sample(term, n);
                assert_eq!(shape(&body).is_ok(), (min..=max).contains(&n));
                assert_eq!(Body::rotation_v3(&body).is_some(), (min..=max).contains(&n));
                if n == min || n == max {
                    let row = Body::rotation_v3(&body).unwrap();
                    assert!(row.is_rotation_v3());
                    assert!(!row.is_voted_act_v4() && !row.is_personal_act_v3());
                    assert_eq!(row.row().policy_class(), Some(crate::shared::class::POLICY));
                    assert_eq!(Op::Devnet(row).version(), VERSION);
                    let bytes = reg.encode_vec(&ty, &body).unwrap();
                    assert_eq!(bytes.len(), 144 + n);
                    let mut reader = Reader::new(&bytes);
                    assert_eq!(reg.decode(&ty, &mut reader).unwrap(), body);
                    assert_eq!(reader.remaining(), 0);
                    assert!(reg.decode(&ty, &mut Reader::new(&bytes[..bytes.len() - 1])).is_err());
                }
            }
        }
    }

    #[test]
    fn no_implicit_source_version_or_previous_approval() {
        let body = sample(0, 1023);
        let row = body.as_struct().unwrap();
        for column in 0..8 {
            let mut fields = row.to_vec();
            fields[column] = match column {
                1 | 3 => Value::Uint(u128::from(u32::MAX) + 1),
                2 => Value::Uint(0),
                7 => Value::Bytes(vec![2; 1023]),
                _ => Value::b32(&ZERO32),
            };
            assert!(shape(&Value::Struct(fields)).is_err());
        }
        for n in 0..8 {
            assert!(shape(&Value::Struct(row[..n].to_vec())).is_err());
        }
        let mut extra = row.to_vec();
        extra.push(Value::Uint(0));
        assert!(shape(&Value::Struct(extra)).is_err());
        assert!(Body::rotation_v3(&sample(1, 1023)).is_none());
        assert!(Body::rotation_v3(&sample(0, 1105)).is_none());
    }
}
