//! Declaration and firing of a work's two-part state machine.
use crate::{
    codes::{self, Reject},
    hash::{word_u64, B32, ZERO32},
    header::TxHeader,
    nft_works::{program::Edge, MACHINE_SET, STATE_FIRE},
    rules::Rules,
    schema::{Fields, Ty::*, Value},
};

pub fn fields(code: u16) -> Option<Fields> {
    let mut fields = crate::nft_works::program::fields(code);
    fields.extend(match code {
        MACHINE_SET => vec![
            ("workStates", Uint(8)),
            ("fromMasks", List(Box::new(Uint(32)), 40)),
            ("whileMasks", List(Box::new(Uint(32)), 40)),
            ("derive", List(Box::new(Struct("Derive")), 64)),
            ("edgeFlags", List(Box::new(Uint(8)), 40)),
        ],
        STATE_FIRE => vec![
            ("expect", Uint(8)),
            ("expectSince", List(Box::new(Uint(64)), 16)),
            ("serials", List(Box::new(Uint(64)), 16)),
            ("auth", Struct("NftAuth")),
        ],
        _ => return None,
    });
    Some(fields)
}
pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![("Derive", vec![("workState", Uint(8)), ("unitState", Uint(8)), ("shows", Uint(8))])]
}
pub fn bounds(code: u16) -> Option<(u64, u64)> {
    match code {
        MACHINE_SET => Some((20_300, 4_001)),
        STATE_FIRE => Some((15_700, 176)),
        _ => None,
    }
}

/// Admission reserves every possible stop, live ballot and unit field.
/// The common authorization reserve also covers the distinct GROUP holders,
/// since a group fact and a collective approval are mutually exclusive.
pub fn admission_extra(code: u16, v: &Value, rules: &Rules) -> Option<u64> {
    match code {
        MACHINE_SET => Some(12_000 + 1_000 * u64::from(rules.max_machine_transitions)),
        STATE_FIRE => {
            let n = v.as_struct()?.get(7)?.as_list()?.len() as u64;
            if n > 16 {
                return None;
            }
            let reserve = crate::actions::nft_limits::field_reserve(rules);
            Some(reserve + 3_500 * n.saturating_sub(1) + 45_000 * n + 2_500)
        }
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub work: B32,
    pub scope: u8,
    pub states: Vec<(B32, B32, u8)>,
    pub edges: Vec<Edge>,
    pub work_states: u8,
    pub sources: Vec<u32>,
    pub guards: Vec<u32>,
    pub derive: Vec<(u8, u8, u8)>,
    pub flags: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fire {
    pub work: B32,
    pub class: u8,
    pub transition: u8,
    pub result: u64,
    pub expect: u8,
    pub since: Vec<u64>,
    pub serials: Vec<u64>,
}

fn malformed() -> Reject {
    Reject::new(codes::MALFORMED)
}
fn rule(f: u32, p: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, f, p)
}
fn num<T: TryFrom<u128>>(v: &Value) -> Result<T, Reject> {
    v.as_uint().and_then(|n| T::try_from(n).ok()).ok_or_else(malformed)
}
fn list(v: &Value) -> Result<&[Value], Reject> {
    v.as_list().ok_or_else(malformed)
}
fn numbers<T: TryFrom<u128>>(v: &Value) -> Result<Vec<T>, Reject> {
    list(v)?.iter().map(num).collect()
}
fn work(v: &Value) -> Result<B32, Reject> {
    v.as_b32().filter(|id| *id != ZERO32).ok_or_else(|| rule(1, 0))
}
fn word(v: &Value) -> Result<B32, Reject> {
    v.as_b32().ok_or_else(malformed)
}

pub fn fire(body: &Value) -> Result<Fire, Reject> {
    let [id, c, serial, tr, result, expect, since, serials, a] = body.as_struct().ok_or_else(malformed)? else {
        return Err(malformed());
    };
    let work = work(id)?;
    let class = num(c)?;
    if num::<u64>(serial)? != 0 {
        return Err(rule(3, 0));
    }
    let serials = numbers::<u64>(serials)?;
    let since = numbers::<u64>(since)?;
    if serials.len() > 16 {
        return Err(Reject::field(codes::FIELD_BOUND, 8, 0));
    }
    if (class == 0) != serials.is_empty() {
        return Err(rule(8, 0));
    }
    if let Some(i) = serials.windows(2).position(|p| p[0] >= p[1]) {
        return Err(rule(8, i as u32 + 2));
    }
    if !since.is_empty() && since.len() != serials.len().max(1) {
        return Err(rule(7, 0));
    }
    super::authority::check_auth(a, 9)?;
    Ok(Fire { work, class, transition: num(tr)?, result: num(result)?, expect: num(expect)?, since, serials })
}

pub fn declaration(body: &Value, r: &Rules) -> Result<Declaration, Reject> {
    let [id, scope, states, edges, work_states, src, guards, derive, flags] = body.as_struct().ok_or_else(malformed)?
    else {
        return Err(malformed());
    };
    let work = work(id)?;
    let scope = num::<u8>(scope)?;
    if !(1..=3).contains(&scope) {
        return Err(Reject::field(codes::BAD_ENUM, 2, 0));
    }
    let states = list(states)?;
    let edges = list(edges)?;
    let derive = list(derive)?;
    let max_rows = crate::actions::nft_limits::limits(r).derive;
    for (field, n, lo, hi) in [
        (3, states.len(), 2, r.max_machine_states.min(20)),
        (4, edges.len(), 1, r.max_machine_transitions.min(40)),
        (8, derive.len(), 0, max_rows),
    ] {
        if !(lo..=usize::from(hi)).contains(&n) {
            return Err(Reject::field(codes::FIELD_BOUND, field, 0));
        }
    }
    let count = states.len() as u8;
    let ws = num::<u8>(work_states)?;
    let valid_part = match scope {
        1 => ws == count,
        2 => ws == 0,
        _ => ws > 0 && ws < count,
    };
    if !valid_part {
        return Err(rule(5, 0));
    }
    let mut rows = Vec::new();
    let mut terminal = 0u32;
    for (i, row) in states.iter().enumerate() {
        let [manifest, content, flags] = row.as_struct().ok_or_else(malformed)? else { return Err(malformed()) };
        let f = num::<u8>(flags)?;
        if f & (if i < usize::from(ws) { 0x8c } else { 0xf0 }) != 0 {
            return Err(rule(3, i as u32 + 1));
        }
        if f & 0x28 != 0 {
            terminal |= 1 << i;
        }
        rows.push((word(manifest)?, word(content)?, f));
    }
    let sources = numbers::<u32>(src)?;
    let guards = numbers::<u32>(guards)?;
    let flags = numbers::<u8>(flags)?;
    for (field, n) in [(6, sources.len()), (7, guards.len()), (9, flags.len())] {
        if n != edges.len() {
            return Err(rule(field, 0));
        }
    }
    let mut transitions = Vec::new();
    let mut lazy_sources = vec![0u32; states.len()];
    for (i, v) in edges.iter().enumerate() {
        let pos = i as u32 + 1;
        let [f, t, k, a, r] = v.as_struct().ok_or_else(malformed)? else { return Err(malformed()) };
        let e = Edge { from: num(f)?, to: num(t)?, trigger: num(k)?, arg: num(a)?, reference: word(r)? };
        let Edge { from, to, trigger, arg, reference } = e;
        let zero = reference == ZERO32;
        let time = word_u64(&reference);
        let valid = match trigger {
            1 | 2 | 10 | 11 => arg > 0 && zero,
            3 | 4 | 8 | 9 => arg == 0 && time.is_some(),
            5 => !zero,
            6 => !zero && (1..=u64::from(u32::MAX)).contains(&arg),
            7 => (1..=16).contains(&arg) && time.is_some(),
            12 => arg <= 1 && zero,
            13 => arg <= 3 && time.is_some_and(|n| n < 16),
            14 => arg == 0 && zero,
            15 => arg == 0 && time.is_some_and(|n| n < 16),
            _ => return Err(Reject::field(codes::BAD_ENUM, 4, pos)),
        };
        let unit = from >= ws;
        if !valid
            || from.max(to) >= count
            || from == to
            || transitions.last().is_some_and(|p| *p >= e)
            || !unit && matches!(trigger, 2 | 3 | 6 | 12 | 14)
            || unit && trigger == 15
        {
            return Err(rule(4, pos));
        }
        let mask = sources[i];
        if mask.trailing_zeros() != u32::from(from)
            || mask >> count != 0
            || (to >= ws) != unit
            || !unit && mask >> ws != 0
            || mask & (1 << to) != 0
        {
            return Err(rule(6, pos));
        }
        if terminal & mask != 0 {
            return Err(rule(3, (terminal & mask).trailing_zeros() + 1));
        }
        if matches!(trigger, 1 | 2 | 5 | 6) && mask >> to != 0
            || matches!(trigger, 10 | 11 | 13..=15) && rows[to as usize].2 & 8 != 0
        {
            return Err(rule(4, pos));
        }
        if guards[i] >> ws != 0 || guards[i] != 0 && (!unit || trigger >= 10) {
            return Err(rule(7, pos));
        }
        if flags[i] > 1 || flags[i] != 0 && (!unit || trigger >= 10) {
            return Err(rule(9, pos));
        }
        if matches!(trigger, 10..=13 | 15) {
            lazy_sources[to as usize] |= mask;
        }
        transitions.push(e);
    }
    // Removing vertices without predecessors leaves exactly those in or after a cycle.
    let mut left = (1u32 << count) - 1;
    while left != 0 {
        let before = left;
        for (i, src) in lazy_sources.iter().enumerate() {
            if src & left == 0 {
                left &= !(1 << i)
            }
        }
        if left == before {
            return Err(rule(4, 0));
        }
    }
    let mut shows = Vec::new();
    for (i, v) in derive.iter().enumerate() {
        let [w, u, t] = v.as_struct().ok_or_else(malformed)? else { return Err(malformed()) };
        let (w, u, t) = (num::<u8>(w)?, num::<u8>(u)?, num::<u8>(t)?);
        if w >= ws
            || u.min(t) < ws
            || u.max(t) >= count
            || rows[t as usize].2 & 8 != 0
            || shows.last().is_some_and(|&(a, b, _)| (a, b) >= (w, u))
        {
            return Err(rule(8, i as u32 + 1));
        }
        shows.push((w, u, t));
    }
    Ok(Declaration {
        work,
        scope,
        states: rows,
        edges: transitions,
        work_states: ws,
        sources,
        guards,
        derive: shows,
        flags,
    })
}

pub fn check(code: u16, body: &Value, _h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    match code {
        MACHINE_SET => declaration(body, r).map(drop),
        STATE_FIRE => fire(body).map(drop),
        _ => Err(Reject::new(codes::UNKNOWN_OP)),
    }
}

#[cfg(test)]
mod tests;
