//! A conservation entry or a storage payment against a unique receipt.
use super::*;

pub fn fields(code: u16) -> Fields {
    use Ty::*;
    let mut f = vec![("workId", BytesN(32))];
    match code {
        CONSERVE => f.extend([
            ("kind", Uint(8)),
            ("item", Uint(8)),
            ("family", Uint(8)),
            ("renditionHash", BytesN(32)),
            ("recordHash", BytesN(32)),
            ("cid", Bytes(64)),
            ("as", Uint(8)),
            ("funding", Uint(8)),
            ("fromMs", Uint(64)),
            ("toMs", Uint(64)),
            ("cost", Uint(128)),
        ]),
        ENDOW_DRAW => f.extend([
            ("as", Uint(8)),
            ("amount", Uint(128)),
            ("family", Uint(8)),
            ("funding", Uint(8)),
            ("operator", BytesN(32)),
            ("receipt", BytesN(32)),
            ("fromMs", Uint(64)),
            ("toMs", Uint(64)),
            ("cost", Uint(128)),
        ]),
        _ => f.push(("amount", Uint(128))),
    }
    f
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct CareAction {
    pub work: B32,
    pub kind: u8,
    pub item: u8,
    pub family: u8,
    pub rendition: B32,
    pub record: B32,
    pub cid: Vec<u8>,
    pub role: u8,
    pub funding: u8,
    pub start: u64,
    pub end: u64,
    pub cost: u128,
    pub amount: u128,
}
const MAX: u128 = 21_000_000_000_000_000_000_000_000_000;
pub fn parse(code: u16, a: &[Value]) -> Result<CareAction, Reject> {
    let malformed = Reject::new(codes::MALFORMED);
    if a.len() != fields(code).len() {
        return Err(malformed);
    }
    let mut x = CareAction { work: word(&a[0], 1, 0)?, ..Default::default() };
    let rule = |i| Reject::field(codes::FIELD_RULE, i, 0);
    let en = |i: u32, min, max| {
        a[i as usize - 1].as_uint().filter(|n| (min..=max).contains(n)).map(|n| n as u8).ok_or(Reject::field(
            codes::BAD_ENUM,
            i,
            0,
        ))
    };
    let amount = |i: u32, min| {
        a[i as usize - 1].as_uint().filter(|n| (min..=MAX).contains(n)).ok_or(Reject::field(codes::FIELD_BOUND, i, 0))
    };
    let time = |i: usize| a[i - 1].as_uint().and_then(|n| u64::try_from(n).ok()).ok_or(malformed);
    if code == ENDOW_PAY {
        x.amount = amount(2, 1)?;
        return Ok(x);
    }
    if code == ENDOW_DRAW {
        x.kind = 9;
        x.role = en(2, 1, 3)?;
        x.amount = amount(3, 1)?;
        x.family = en(4, 1, 2)?;
        x.funding = en(5, 1, 2)?;
        x.rendition = a[5].as_b32().ok_or(malformed)?;
        x.record = word(&a[6], 7, 0)?;
        x.start = time(8)?;
        x.end = time(9)?;
        if x.end != 0 && x.end <= x.start {
            return Err(rule(9));
        }
        x.cost = amount(10, 1)?;
        if x.amount > x.cost {
            return Err(rule(10));
        }
        return Ok(x);
    }
    x.kind = en(2, 1, 9)?;
    if matches!(x.kind, 6 | 8) {
        return Err(Reject::field(codes::BAD_ENUM, 2, 0));
    }
    x.item = a[2].as_uint().and_then(|n| u8::try_from(n).ok()).ok_or(malformed)?;
    if if x.kind == 5 { !matches!(x.item, 0 | 1 | 3 | 5 | 6 | 7) } else { x.item != 0 } {
        return Err(rule(3));
    }
    x.family = en(4, 0, 2)?;
    if (x.family != 0) != matches!(x.kind, 7 | 9) {
        return Err(rule(4));
    }
    x.rendition = a[4].as_b32().ok_or(malformed)?;
    if x.kind != 9 && (x.rendition == ZERO32) != (x.kind == 5) {
        return Err(rule(5));
    }
    x.record = a[5].as_b32().ok_or(malformed)?;
    if (x.record == ZERO32) != (x.kind == 7) {
        return Err(rule(6));
    }
    let cid = a[6].as_bytes().ok_or(malformed)?;
    if !cid.is_empty() && !crate::ids::is_cid(cid) {
        return Err(Reject::field(codes::BAD_CID, 7, 0));
    }
    if x.kind == 7 && cid.is_empty() {
        return Err(rule(7));
    }
    x.cid = cid.to_vec();
    x.role = en(8, 1, 3)?;
    if x.role == 3 && x.kind != 7 {
        return Err(rule(8));
    }
    x.funding = en(9, 0, 2)?;
    if (x.funding != 0) != (x.kind == 9) {
        return Err(rule(9));
    }
    x.start = time(10)?;
    if x.kind != 9 && x.start != 0 {
        return Err(rule(10));
    }
    x.end = time(11)?;
    if x.end != 0 && (x.kind != 9 || x.end <= x.start) {
        return Err(rule(11));
    }
    x.cost = amount(12, 0)?;
    if x.kind != 9 && x.cost != 0 {
        return Err(rule(12));
    }
    Ok(x)
}
