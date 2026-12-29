//! Parties, ballots, fields and terms under the registered work rules.
use super::authority::check_auth;
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty::*, Value},
};

pub fn fields(code: u16) -> Option<Fields> {
    let w = ("workId", BytesN(32));
    let c = ("classIndex", Uint(8));
    let q = ("serial", Uint(64));
    let p = ("party", Uint(8));
    let x = ("cancel", Uint(8));
    let a = ("auth", Struct("NftAuth"));
    Some(match code {
        0x1801 => vec![w, p, ("newRef", BytesN(32)), ("newVersion", Uint(32)), x, a],
        0x1802 => vec![w, p, ("actHash", BytesN(32)), q],
        0x1803 => vec![
            ("ballotId", BytesN(32)),
            ("side", Uint(8)),
            ("quantity", Uint(64)),
            ("serials", List(Box::new(Uint(64)), 16)),
        ],
        0x1804 => vec![w, ("fields", List(Box::new(Struct("NftFieldSpec")), 16))],
        0x1805 => vec![
            w,
            ("field", Uint(8)),
            c,
            q,
            ("as", Uint(8)),
            ("value", Int(128)),
            ("hash", BytesN(32)),
            ("expectCount", Uint(64)),
            a,
        ],
        0x1806 => vec![w, c, q, ("maxPay", Uint(128)), a],
        0x1807 => vec![w, c, ("which", Uint(8)), ("value", Uint(64)), x, a],
        0x1808 => vec![w, c, ("claimer", BytesN(32)), ("source", Uint(64)), a],
        0x1809 => vec![w, c, q],
        _ => return None,
    })
}

pub fn nested() -> Vec<(&'static str, Fields)> {
    // The four marks have fixed positions. There is no list length on the wire.
    vec![(
        "NftFieldSpec",
        vec![
            ("scope", Uint(8)),
            ("type", Uint(8)),
            ("flags", Uint(8)),
            ("min", Int(128)),
            ("max", Int(128)),
            ("start", Int(128)),
            ("maxStep", Uint(128)),
            ("minGapMs", Uint(64)),
            ("staleMs", Uint(64)),
            ("writer", Uint(8)),
            ("fallback", Uint(8)),
            ("resetBy", Uint(8)),
            ("markCount", Uint(8)),
            ("mark0", Int(128)),
            ("mark1", Int(128)),
            ("mark2", Int(128)),
            ("mark3", Int(128)),
            ("nameHash", BytesN(32)),
        ],
    )]
}

/// Start the meter with the fixed part. The handler adds the work of
/// reading terms, resolving authority and changing the positions it uses.
pub fn nominal(code: u16) -> Option<u64> {
    Some(match code {
        0x1801 => 17_200,
        0x1802 => 24_200,
        0x1803 => crate::work::NftQuotes::W1.role_vote,
        0x1804 | 0x1806 => 20_200,
        0x1805 => 19_200,
        0x1807 => 18_200,
        0x1808 => 23_200,
        0x1809 => 15_700,
        _ => return None,
    })
}

pub fn bounds(code: u16) -> Option<(u64, u64)> {
    Some(match code {
        0x1801 => (32_200, 176),
        0x1802 => (48_200, 260),
        0x1803 => (520_200, 151 + 16 * (257 + 265)),
        0x1804 => (20_200, 1741),
        0x1805 => (42_200, 240 + 145 + 176),
        0x1806 => (65_200, 16 * 151 + 176),
        0x1807 => (31_200, 176),
        0x1808 => (263_200, 8192),
        0x1809 => (38_700, 0),
        _ => return None,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Spec {
    pub scope: u8,
    pub kind: u8,
    pub flags: u8,
    pub min: i128,
    pub max: i128,
    pub start: i128,
    pub max_step: u128,
    pub min_gap_ms: u64,
    pub stale_ms: u64,
    pub writer: u8,
    pub fallback: u8,
    pub reset_by: u8,
    pub mark_count: u8,
    pub marks: [i128; 4],
    pub name_hash: B32,
}

impl Spec {
    fn decode(v: &Value) -> Option<Self> {
        let f = v.as_struct()?;
        if f.len() != 18 {
            return None;
        }
        Some(Self {
            scope: f[0].as_uint()?.try_into().ok()?,
            kind: f[1].as_uint()?.try_into().ok()?,
            flags: f[2].as_uint()?.try_into().ok()?,
            min: f[3].as_int()?,
            max: f[4].as_int()?,
            start: f[5].as_int()?,
            max_step: f[6].as_uint()?,
            min_gap_ms: f[7].as_uint()?.try_into().ok()?,
            stale_ms: f[8].as_uint()?.try_into().ok()?,
            writer: f[9].as_uint()?.try_into().ok()?,
            fallback: f[10].as_uint()?.try_into().ok()?,
            reset_by: f[11].as_uint()?.try_into().ok()?,
            mark_count: f[12].as_uint()?.try_into().ok()?,
            marks: [f[13].as_int()?, f[14].as_int()?, f[15].as_int()?, f[16].as_int()?],
            name_hash: f[17].as_b32()?,
        })
    }

    fn validate(&self, i: u32) -> Result<(), Reject> {
        let fail = |c| Reject::field(c, 2, i);
        if self.mark_count > 4 || self.writer > 16 || self.fallback > 16 || self.reset_by > 16 {
            return Err(fail(0x0109));
        }
        if !matches!(self.scope, 1 | 2) || !(1..=5).contains(&self.kind) {
            return Err(fail(0x010a));
        }
        if self.flags > 1
            || !(self.min..=self.max).contains(&self.start)
            || (self.kind == 1 && self.start != self.min)
            || (self.kind == 2 && self.start != self.max)
            || (self.kind >= 4 && self.max_step != 0)
            || (self.kind == 5 && (self.min != 0 || self.max != 0))
            || (self.reset_by != 0 && !matches!(self.kind, 2 | 3))
            || (self.mark_count != 0 && self.kind > 2)
            || self.writer == 0
            || self.writer == self.fallback
            || ((self.fallback == 0) != (self.stale_ms == 0))
            || self.name_hash == ZERO32
        {
            return Err(fail(0x010d));
        }
        let mut prev = self.start;
        for (j, &m) in self.marks.iter().enumerate() {
            if j >= usize::from(self.mark_count) {
                if m != 0 {
                    return Err(fail(0x010d));
                }
            } else {
                if !(self.min..=self.max).contains(&m) || (if self.kind == 1 { m <= prev } else { m >= prev }) {
                    return Err(fail(0x010d));
                }
                prev = m;
            }
        }
        Ok(())
    }
}

pub enum Action {
    Replace { party: u8, reference: B32, version: u32, cancel: bool },
    Open { party: u8, act: B32, serial: u64 },
    Vote { side: u8, quantity: u64, serials: Vec<u64> },
    Declare(Vec<Spec>),
    Write { field: u8, c: u8, serial: u64, role: u8, value: i128, hash: B32, expect: u64 },
    Renew { c: u8, serial: u64, max_pay: u128 },
    Lower { c: u8, which: u8, value: u64, cancel: bool },
    Claim { c: u8, claimer: B32, source: u64 },
    Settle { c: u8, serial: u64 },
}

pub fn parse(code: u16, body: &Value, r: &Rules) -> Result<(B32, Action), Reject> {
    use Action::*;
    let shape = |f| Reject::field(0x010d, f, 0);
    let limit = |f| Reject::field(0x0109, f, 0);
    let choice = |f| Reject::field(0x010a, f, 0);
    let n = fields(code).ok_or_else(|| Reject::new(codes::UNKNOWN_OP))?.len();
    let f = body.as_struct().filter(|v| v.len() == n).ok_or_else(|| shape(0))?;
    let num = |i: usize| f[i - 1].as_uint().ok_or_else(|| shape(i as u32));
    let u = |i: usize| u64::try_from(num(i)?).map_err(|_| limit(i as u32));
    let byte = |i: usize| u8::try_from(num(i)?).map_err(|_| limit(i as u32));
    let b = |i: usize| f[i - 1].as_b32().ok_or_else(|| shape(i as u32));
    let nz = |i| b(i).and_then(|v| if v == ZERO32 { Err(shape(i as u32)) } else { Ok(v) });
    let id = nz(1)?;
    let class = || byte(2).and_then(|v| if v == 0 { Err(limit(2)) } else { Ok(v) });
    let party = || class().and_then(|v| if v > 16 { Err(limit(2)) } else { Ok(v) });
    let cancel = || match byte(5)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(limit(5)),
    };
    let action = match code {
        0x1801 => {
            let party = party()?;
            let reference = b(3)?;
            let version = u32::try_from(num(4)?).map_err(|_| limit(4))?;
            let cancel = cancel()?;
            if cancel && reference != ZERO32 {
                return Err(shape(3));
            }
            if reference == ZERO32 && version != 0 {
                return Err(shape(4));
            }
            check_auth(&f[5], 6)?;
            Replace { party, reference, version, cancel }
        }
        0x1802 => Open { party: party()?, act: nz(3)?, serial: u(4)? },
        0x1803 => {
            let side = byte(2)?;
            if !matches!(side, 1 | 2) {
                return Err(choice(2));
            }
            let quantity = u(3)?;
            if quantity > i64::MAX as u64 {
                return Err(limit(3));
            }
            let mut serials = Vec::new();
            let units = f[3].as_list().ok_or_else(|| shape(4))?;
            if units.len() > 16 || (quantity == 0) == units.is_empty() {
                return Err(shape(4));
            }
            for (j, v) in units.iter().enumerate() {
                let sn = v.as_uint().and_then(|v| u64::try_from(v).ok()).ok_or_else(|| shape(4))?;
                if serials.last().is_some_and(|&prev| sn <= prev) {
                    return Err(Reject::field(0x010d, 4, j as u32 + 1));
                }
                serials.push(sn);
            }
            Vote { side, quantity, serials }
        }
        0x1804 => {
            let values = f[1].as_list().ok_or_else(|| shape(2))?;
            let max_fields = crate::actions::nft_limits::limits(r).fields;
            if !(1..=usize::from(max_fields)).contains(&values.len()) {
                return Err(limit(2));
            }
            let mut specs = Vec::new();
            for (i, v) in values.iter().enumerate() {
                let j = i as u32 + 1;
                let spec = Spec::decode(v).ok_or_else(|| Reject::field(0x010d, 2, j))?;
                spec.validate(j)?;
                specs.push(spec);
            }
            Declare(specs)
        }
        0x1805 => {
            let field = byte(2)?;
            if field > 15 {
                return Err(limit(2));
            }
            let (c, serial) = (byte(3)?, u(4)?);
            if (c == 0) != (serial == 0) {
                return Err(shape(4));
            }
            let role = byte(5)?;
            if !(1..=3).contains(&role) {
                return Err(choice(5));
            }
            let value = f[5].as_int().ok_or_else(|| shape(6))?;
            if role == 3 && value != 0 {
                return Err(shape(6));
            }
            check_auth(&f[8], 9)?;
            Write { field, c, serial, role, value, hash: b(7)?, expect: u(8)? }
        }
        0x1806 => {
            let (c, serial, max_pay) = (class()?, u(3)?, num(4)?);
            if serial == 0 {
                return Err(limit(3));
            }
            if max_pay > 21 * 10u128.pow(27) {
                return Err(limit(4));
            }
            check_auth(&f[4], 5)?;
            Renew { c, serial, max_pay }
        }
        0x1807 => {
            let c = class()?;
            let which = byte(3)?;
            if !matches!(which, 1 | 2) {
                return Err(choice(3));
            }
            let value = u(4)?;
            let cancel = cancel()?;
            if (value == 0) != cancel {
                return Err(shape(4));
            }
            check_auth(&f[5], 6)?;
            Lower { c, which, value, cancel }
        }
        0x1808 => {
            let c = class()?;
            let claimer = nz(3)?;
            check_auth(&f[4], 5)?;
            Claim { c, claimer, source: u(4)? }
        }
        0x1809 => {
            let (c, serial) = (byte(2)?, u(3)?);
            if (c == 0) != (serial == 0) {
                return Err(shape(3));
            }
            Settle { c, serial }
        }
        _ => return Err(Reject::new(codes::UNKNOWN_OP)),
    };
    Ok((id, action))
}

pub fn check(code: u16, body: &Value, _h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    parse(code, body, r).map(|_| ())
}
