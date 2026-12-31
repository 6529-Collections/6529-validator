use super::layout::fields;
use crate::{
    beyond::authority::{check_auth, empty},
    codes::{self, Reject},
    hash::ZERO32,
    header::TxHeader,
    rules::Rules,
    schema::{devnet_registry, Value},
};

fn valid(ok: bool, code: u16, field: u32, item: u32) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(Reject::field(code, field, item))
    }
}
fn shape(ok: bool, field: u32) -> Result<(), Reject> {
    valid(ok, 0x010d, field, 0)
}
fn bound(ok: bool, field: u32) -> Result<(), Reject> {
    valid(ok, 0x0109, field, 0)
}
fn variant(ok: bool, field: u32) -> Result<(), Reject> {
    valid(ok, 0x010a, field, 0)
}

fn declaration(v: &[Value], max_scopes: u8) -> Result<(), Reject> {
    let n = |i: usize| v[i - 1].as_uint().unwrap();
    let scopes = v[10].as_list().unwrap();
    let recovery = scopes.iter().any(|x| x.as_struct().unwrap()[0].as_uint() == Some(11));
    bound(n(4) <= 1, 4)?;
    variant(n(3) <= 63, 3)?;
    shape(n(2) != 0 || n(3) == 0, 3)?;
    shape(n(3) & 1 != 0 || n(4) == 0, 4)?;
    shape((n(3) & 1 != 0) == (n(5) != 0), 5)?;
    shape(n(6) >= n(5) && (n(3) & 1 != 0 || recovery || n(6) == 0), 6)?;
    shape(n(3) & 1 != 0 || recovery || n(7) == 0, 7)?;
    shape((n(3) & 2 != 0) == (n(8) != 0), 8)?;
    shape(n(9) >= n(8) && (n(3) & 2 != 0 || n(9) == 0), 9)?;
    shape(n(3) & 2 != 0 || n(10) == 0, 10)?;
    bound(scopes.len() <= usize::from(max_scopes), 11)?;
    let mut prev = None;
    for (i, scope) in scopes.iter().enumerate() {
        let s = scope.as_struct().unwrap();
        let pos = i as u32 + 1;
        let num = |j: usize| s[j].as_uint().unwrap();
        let key = (num(0), num(1));
        valid(prev.is_none_or(|p| p < key), 0x010d, 11, pos)?;
        prev = Some(key);
        valid((9..=11).contains(&num(0)) && num(4) <= 5, 0x010a, 11, pos)?;
        let ok = num(2) == 0
            && num(12) == 0
            && num(3) <= 1
            && match num(0) {
                9 => {
                    (num(4) == 0) == (num(6) == 0)
                        && matches!(num(4), 1 | 3 | 4) == (num(5) > 0)
                        && (num(4) == 5) == (num(7) > 0)
                        && num(7) <= 10_000
                        && (9..12).all(|j| num(j) == 0)
                }
                10 => (3..9).all(|j| num(j) == 0) && num(9) > 0 && num(11) == 0,
                11 => (3..9).all(|j| num(j) == 0) && num(10) == 0 && num(11) > 0 && num(9) + num(11) <= n(6),
                _ => false,
            };
        valid(ok, 0x010d, 11, pos)?;
    }
    Ok(())
}

fn targets(xs: &[Value], field: u32, release: bool, single: bool) -> Result<(), Reject> {
    bound(release || !xs.is_empty(), field)?;
    let mut prev = None;
    for (i, target) in xs.iter().enumerate() {
        let pos = if single { 0 } else { i as u32 + 1 };
        let t = target.as_struct().unwrap();
        let key = (t[0].as_uint().unwrap(), t[1].as_uint().unwrap(), t[2].as_b32().unwrap());
        let q = t[3].as_uint().unwrap();
        valid(prev.is_none_or(|p| p < key), 0x010d, field, pos)?;
        prev = Some(key);
        valid(key.0 != 0 && (key.1 != 0 || q < 1 << 56), 0x0109, field, pos)?;
        valid(if key.1 == 0 { key.2 != ZERO32 && (q == 0) == release } else { q == 1 }, 0x010d, field, pos)?;
    }
    Ok(())
}

fn accounts(xs: &[Value], field: u32) -> Result<(), Reject> {
    let mut prev = 0;
    for (i, a) in xs.iter().enumerate() {
        let n = a.as_uint().unwrap();
        valid(n > 0, 0x0109, field, i as u32 + 1)?;
        valid(n > prev, 0x010d, field, i as u32 + 1)?;
        prev = n;
    }
    Ok(())
}

fn recovery(v: &[Value], pooled: bool, children: u32, after: u32) -> Result<(), Reject> {
    let xs = v[children as usize - 1].as_list().unwrap();
    let ys = v[children as usize].as_list().unwrap();
    shape(!pooled || xs.is_empty(), children)?;
    shape(!pooled || ys.is_empty(), children + 1)?;
    shape(!pooled || v[after as usize - 1].as_uint() == Some(0), after)?;
    let key = |x: &Value| {
        let row = x.as_struct().unwrap();
        (row[0].as_uint().unwrap(), row[1].as_uint().unwrap())
    };
    for (i, row) in xs.iter().enumerate() {
        let (c, serial) = key(row);
        valid(c > 0 && serial > 0, 0x010d, children, i as u32 + 1)?;
        valid(i == 0 || key(&xs[i - 1]) < (c, serial), 0x010d, children, i as u32 + 1)?;
    }
    for (i, p) in ys.windows(2).enumerate() {
        valid(p[0].as_bytes() < p[1].as_bytes(), 0x010d, children + 1, i as u32 + 2)?;
    }
    Ok(())
}

fn strips(xs: &[Value], count: Option<usize>) -> Result<(), Reject> {
    let mut previous = 0;
    for (i, row) in xs.iter().enumerate() {
        let data = row.as_struct().unwrap();
        let pos = i as u32 + 1;
        if let Some(n) = count {
            let index = data[0].as_uint().unwrap() as usize;
            valid(index >= previous && index < n, 0x010d, 6, pos)?;
            previous = index;
        }
        valid(matches!(data[data.len() - 2].as_uint(), Some(1..=4)), 0x010a, if count.is_some() { 6 } else { 8 }, pos)?;
    }
    Ok(())
}

/// The CE widths also protect direct callers that supply an unencoded body.
pub fn check(code: u16, body: &Value, _h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    let forms = fields(code).ok_or_else(|| Reject::new(codes::UNKNOWN_OP))?;
    let v = body.as_struct().ok_or_else(|| Reject::new(codes::MALFORMED))?;
    shape(v.len() == forms.len(), 1)?;
    let mut encoded = Vec::new();
    for (i, ((_, ty), value)) in forms.iter().zip(v).enumerate() {
        bound(devnet_registry().encode(ty, value, &mut encoded).is_ok(), i as u32 + 1)?;
    }
    let n = |i: usize| v[i - 1].as_uint().unwrap();
    let id = |i: usize| v[i - 1].as_b32().unwrap();
    let list = |i: usize| v[i - 1].as_list().unwrap();
    let caps = crate::actions::nft_limits::limits(r);
    let within = |field: u32, max: u8| bound(list(field as usize).len() <= usize::from(max), field);
    shape(id(1) != ZERO32, 1)?;
    let field = match code {
        0x1840 => return declaration(v, caps.scopes),
        0x1841 => {
            variant(matches!(n(2), 1 | 2), 2)?;
            shape(n(2) != 1 || n(3) == 0, 3)?;
            variant(matches!((n(2), n(4)), (1, 1..=8) | (2, 10..=17)), 4)?;
            6
        }
        0x1842 | 0x184a => {
            bound(n(3) > 0, 3)?;
            within(4, caps.targets)?;
            targets(list(4), 4, false, false)?;
            5
        }
        0x1843 => {
            // COURT_RELEASE keeps its CE maximum. Step 6 bounds the
            // orders imposing a stop, not releases of existing stops.
            shape(n(5) > 0 || !list(3).is_empty() || !list(6).is_empty(), 3)?;
            targets(list(3), 3, true, false)?;
            bound((1..=3).contains(&n(4)), 4)?;
            bound(n(5) <= 1, 5)?;
            accounts(list(6), 6)?;
            7
        }
        0x1844 => {
            targets(&v[2..3], 3, false, true)?;
            within(4, caps.targets)?;
            recovery(v, v[2].as_struct().unwrap()[1].as_uint() == Some(0), 4, 9)?;
            variant(matches!(n(6), 1 | 2), 6)?;
            shape(id(7) != ZERO32, 7)?;
            8
        }
        0x1845 => {
            bound(n(2) > 0, 2)?;
            shape((n(3) != 0) == (id(4) == ZERO32), 4)?;
            shape(if n(3) == 0 { n(5) != 0 } else { n(5) == 1 }, 5)?;
            within(6, caps.targets)?;
            recovery(v, n(3) == 0, 6, 10)?;
            within(8, caps.strip)?;
            strips(list(8), None)?;
            return bound(n(9) <= 612, 9);
        }
        0x1846 => {
            bound(n(3) > 0, 3)?;
            bound(n(4) <= 1, 4)?;
            shape(n(4) > 0 || !list(5).is_empty(), 5)?;
            accounts(list(5), 5)?;
            6
        }
        0x1847 => {
            bound(n(3) > 0, 3)?;
            variant(matches!(n(4), 1 | 2), 4)?;
            shape(id(5) != ZERO32, 5)?;
            bound((1..=21_000_000_000_000_000_000_000_000_000).contains(&n(6)), 6)?;
            7
        }
        0x1848 => {
            shape(n(2) != 0 || n(3) == 0, 3)?;
            variant(matches!(n(4), 1..=3), 4)?;
            shape(id(5) != ZERO32, 5)?;
            7
        }
        0x1849 => {
            let count = list(3).len();
            within(3, caps.targets)?;
            targets(list(3), 3, false, false)?;
            for field in [4, 5] {
                shape(list(field).is_empty() || list(field).len() == count, field as u32)?;
            }
            within(6, caps.strip)?;
            strips(list(6), Some(count))?;
            bound(n(7) <= 576, 7)?;
            8
        }
        0x184b => {
            bound(n(2) != 0, 2)?;
            shape((n(3) != 0) == (id(4) == ZERO32), 4)?;
            bound(n(5) <= 1, 5)?;
            shape(n(5) != 0 || v[5] == empty(), 6)?;
            6
        }
        _ => return Err(Reject::new(codes::UNKNOWN_OP)),
    };
    check_auth(&v[field - 1], field as u32)
}
