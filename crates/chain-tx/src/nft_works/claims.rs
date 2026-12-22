//! Claims bind what the issuer saw. A catalogue belongs to its author.
use super::*;

pub fn fields(code: u16) -> Fields {
    use Ty::{Bytes, BytesN, Uint};
    match code {
        ATTEST => vec![
            ("subjectKind", Uint(8)),
            ("workId", BytesN(32)),
            ("classIndex", Uint(8)),
            ("serial", Uint(64)),
            ("schema", Uint(16)),
            ("bind", BytesN(32)),
            ("expiresMs", Uint(64)),
            ("revocable", Uint(8)),
            ("docHash", BytesN(32)),
            ("ref", BytesN(32)),
            ("data", Bytes(2048)),
            ("slot", Uint(8)),
            ("expect", BytesN(32)),
        ],
        REVOKE => vec![("attId", BytesN(32)), ("slot", Uint(8))],
        ACCEPT => vec![("attId", BytesN(32)), ("show", Uint(8)), ("slot", Uint(8)), ("replace", BytesN(32))],
        _ => vec![("workId", BytesN(32)), ("status", Uint(8)), ("noteHash", BytesN(32))],
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Claim {
    pub subject: u8,
    pub work: B32,
    pub index: u8,
    pub serial: u64,
    pub schema: u16,
    pub lane: u8,
    pub bind: B32,
    pub expiry: u64,
    pub revocable: u8,
    pub doc: B32,
    pub reference: B32,
    pub data: Vec<u8>,
    pub slot: u8,
    pub expect: B32,
}

pub fn parse(code: u16, a: &[Value]) -> Result<Action, Reject> {
    parse_at(code, a, 1024)
}

pub(super) fn parse_at(code: u16, a: &[Value], max_attest_body_bytes: usize) -> Result<Action, Reject> {
    let bad = Reject::new(codes::MALFORMED);
    if a.len() != fields(code).len() {
        return Err(bad);
    }
    let byte = |i: usize| a[i - 1].as_uint().and_then(|n| u8::try_from(n).ok()).ok_or(bad);
    let number = |i: usize| a[i - 1].as_uint().and_then(|n| u64::try_from(n).ok()).ok_or(bad);
    let raw = |i: usize| a[i - 1].as_b32().ok_or(bad);
    let rule = |i| Reject::field(codes::FIELD_RULE, i, 0);
    let en = |i| Reject::field(codes::BAD_ENUM, i, 0);
    if code != ATTEST {
        let id = word(&a[0], 1, 0)?;
        let v = byte(2)?;
        return match code {
            REVOKE => Ok(Action::Revoke(id, v)),
            ACCEPT => {
                if v > 1 {
                    return Err(en(2));
                }
                let slot = byte(3)?;
                let replace = raw(4)?;
                if (v == 1 && slot != 255) != (replace != ZERO32) {
                    return Err(rule(4));
                }
                Ok(Action::Accept(id, v == 1, slot, replace))
            }
            _ if (1..=6).contains(&v) => Ok(Action::Catalogue(id, v, raw(3)?)),
            _ => Err(en(2)),
        };
    }
    let subject = byte(1)?;
    if !matches!(subject, 1 | 2) {
        return Err(en(1));
    }
    let work = word(&a[1], 2, 0)?;
    let index = byte(3)?;
    if (index == 0) != (subject == 1) {
        return Err(rule(3));
    }
    let serial = number(4)?;
    if (serial == 0) != (subject == 1) {
        return Err(rule(4));
    }
    let schema = u16::try_from(number(5)?).map_err(|_| en(5))?;
    let lane = match schema {
        1..=10 => 1,
        32..=34 => 2,
        65..=69 => 3,
        96 => 4,
        35 => 5,
        _ => return Err(en(5)),
    };
    if subject == 2 && matches!(schema, 35 | 65 | 66) {
        return Err(rule(5));
    }
    let bind = word(&a[5], 6, 0)?;
    let expiry = number(7)?;
    if lane == 4 && expiry != 0 {
        return Err(rule(7));
    }
    let revocable = byte(8)?;
    if revocable > 1 {
        return Err(Reject::field(codes::FIELD_BOUND, 8, 0));
    }
    if lane == 4 && revocable != 0 {
        return Err(rule(8));
    }
    let doc = raw(9)?;
    let data = a[10].as_bytes().ok_or(bad)?;
    if doc == ZERO32 && data.is_empty() {
        return Err(rule(9));
    }
    let reference = raw(10)?;
    if lane == 5 && (reference == ZERO32 || reference == work) {
        return Err(rule(10));
    }
    if data.len() > max_attest_body_bytes {
        return Err(Reject::field(codes::FIELD_BOUND, 11, 0));
    }
    let slot = byte(12)?;
    if !matches!(lane, 2 | 3) && slot != 255 {
        return Err(rule(12));
    }
    let expect = raw(13)?;
    if (slot == 255) != (expect == ZERO32) {
        return Err(rule(13));
    }
    Ok(Action::Attest(Box::new(Claim {
        subject,
        work,
        index,
        serial,
        schema,
        lane,
        bind,
        expiry,
        revocable,
        doc,
        reference,
        data: data.to_vec(),
        slot,
        expect,
    })))
}
