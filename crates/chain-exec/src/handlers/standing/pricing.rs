//! ST.4 fixed condition sums, read from immutable terms before charging the operation.
use super::*;
use chain_tx::ops::Op;

#[derive(Clone, Copy)]
enum Read {
    Join,
    Check,
    Claim,
}
fn terms(p: &Pay, phase: Read) -> Exec<u64> {
    let mut sum = 0;
    for (kind, _, a) in &p.nodes {
        let join = matches!(phase, Read::Join);
        let cost = match *kind {
            2..=4 => 100,
            32 => 0,
            33 => 32000,
            35 | 36 => 27000,
            37 if join => match a.first() {
                Some(1 | 2 | 5) => 1000,
                Some(3) => 65300,
                Some(4) => 2000,
                _ => return Err(CORRUPT),
            },
            38 if join => 6800,
            39 if join || matches!(phase, Read::Claim) && a.get(46) == Some(&1) => {
                let unit = match a.first() {
                    Some(1) => 93000,
                    Some(2) => 120000,
                    Some(3) => 109000,
                    _ => return Err(CORRUPT),
                };
                unit * u64::from(*a.get(45).ok_or(CORRUPT)?)
            }
            40 if join => 2000,
            37..=40 => 0,
            _ => return Err(CORRUPT),
        };
        sum += cost;
    }
    Ok(sum)
}
fn join(s: &dyn StateView, fields: &[Value], admission: bool) -> Exec<u64> {
    let id = fields.first().and_then(Value::as_b32).ok_or(CORRUPT)?;
    let act = fields.get(1).and_then(Value::as_uint).ok_or(CORRUPT)?;
    let pay = Pay::load(s, &id)?;
    let phase = if act == 4 { Read::Check } else { Read::Join };
    let Some(p) = pay else { return Ok(if admission { 52100 } else { 15700 }) };
    let cost = terms(&p, phase)?;
    if admission {
        return Ok(52100 + cost);
    }
    let mut work = 15700 + cost;
    if p.store != ZERO32 && matches!(act, 1 | 3 | 5) {
        work += 7600
    }
    if !fields.get(6).and_then(Value::as_bytes).ok_or(CORRUPT)?.is_empty() {
        work += 15200
    }
    let seat = fields.get(2).and_then(Value::as_uint).ok_or(CORRUPT)?;
    if act == 4 || matches!(act, 1 | 3) && seat < 64 && p.mask & (1u64 << seat) != 0 {
        work += chain_tx::work::TrialQuotes::W1.standing_seat
    }
    if act == 5 || act == 4 && p.mode != 1 {
        work += 1000
    }
    Ok(work)
}
fn claim(s: &dyn StateView, fields: &[Value]) -> Exec<u64> {
    let items = fields.first().and_then(Value::as_list).ok_or(CORRUPT)?;
    let mut work = 10300;
    let mut last = None;
    let mut extra = 0;
    for item in items {
        let id = item.as_struct().and_then(|v| v.first()).and_then(Value::as_b32).ok_or(CORRUPT)?;
        if last != Some(id) {
            extra = if let Some(p) = Pay::load(s, &id)? {
                terms(&p, Read::Claim)? + 7600 * u64::from(p.store != ZERO32) + 1000 * u64::from(p.mode != 1)
            } else {
                0
            };
            last = Some(id);
        }
        work += 6000 + extra;
    }
    Ok(work)
}
/// Replace only the stateless standing estimate, retaining the envelope,
/// signatures, state allowance and any policy overhead.
fn adjust<V: StateView + ?Sized>(view: &V, op: &Op, bound: u64, admission: bool) -> Exec<u64> {
    let Op::Devnet(body) = op else { return Ok(bound) };
    let code = body.row().code;
    if !matches!(code, op::JOIN | op::CLAIM) {
        return Ok(bound);
    }
    let fields = body.value().as_struct().ok_or(CORRUPT)?;
    let s = Overlay::new(view);
    let stored = if code == op::JOIN { join(&s, fields, admission)? } else { claim(&s, fields)? };
    let estimate = body.row().work() + op::evidence_work(code, body.value());
    bound.checked_sub(estimate).and_then(|n| n.checked_add(stored)).ok_or(CORRUPT)
}
pub fn price_bound<V: StateView + ?Sized>(view: &V, op: &Op, bound: u64) -> Exec<u64> {
    adjust(view, op, bound, true)
}
pub(crate) fn price_used<V: StateView + ?Sized>(view: &V, op: &Op, bound: u64) -> Exec<u64> {
    adjust(view, op, bound, false)
}
