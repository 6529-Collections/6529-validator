//! A read follows the first due edge. Equal times take declaration order.
use super::*;

#[derive(Clone, Copy, Debug)]
pub(super) struct At {
    pub index: u8,
    pub since: u64,
    pub path: u32,
}
impl At {
    fn new(index: u8, since: u64) -> Self {
        Self { index, since, path: bit(index) }
    }
}
#[derive(Clone, Copy)]
struct Subject<'a> {
    w: &'a B32,
    c: u8,
    q: u64,
    end: u64,
    grace: u64,
}

impl Subject<'_> {
    fn due(&self, s: &dyn StateView, e: &Transition, since: u64) -> Result<Option<u64>, Fail> {
        let due = match e.trigger {
            10 => since.checked_add(e.arg),
            11 => Some(e.arg),
            12 if self.end != 0 => self.end.checked_add(if e.arg == 0 { 0 } else { self.grace }),
            13 | 15 => {
                let k = field_value(self.w, e.reference[31], self.c, self.q);
                let Some(f) = load::<FieldValue>(s, &k)? else { return Ok(None) };
                if e.trigger == 13 {
                    let mark = f.mark_ms[e.arg as usize];
                    (mark != 0).then_some(mark)
                } else if f.written_ms != 0 {
                    let t = u64::try_from(f.value).map_err(|_| ExecError::Invariant("invalid deadline field"))?;
                    Some(t.max(f.written_ms))
                } else {
                    None
                }
            }
            _ => None,
        };
        Ok(due.map(|t| t.max(since)))
    }
}
impl Table {
    fn follow(&self, s: &dyn StateView, subject: Subject<'_>, mut at: At, now: u64) -> Result<At, Fail> {
        for _ in &self.machine.states {
            let mut next: Option<(u64, u8)> = None;
            for (i, e) in self.machine.transitions.iter().enumerate() {
                if self.terms.from_masks[i] & bit(at.index) == 0 {
                    continue;
                }
                if let Some(due) = subject.due(s, e, at.since)? {
                    if due <= now && next.is_none_or(|(best, _)| due < best) {
                        next = Some((due, e.to));
                    }
                }
            }
            let Some((due, index)) = next else { return Ok(at) };
            at.index = index;
            at.since = due;
            at.path |= bit(index);
        }
        Err(ExecError::Invariant("cycle in timed transitions").into())
    }

    pub(super) fn ws(&self, s: &dyn StateView, w: &B32, now: u64) -> Result<At, Fail> {
        if self.terms.work_states == 0 {
            return Ok(At::new(NO_STATE, 0));
        }
        let sub = Subject { w, c: 0, q: 0, end: 0, grace: 0 };
        self.follow(s, sub, At::new(self.machine.work_state, self.terms.work_since_ms), now)
    }
    pub(super) fn us(&self, s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<At, Fail> {
        if q == 0 || self.machine.states.len() == usize::from(self.terms.work_states) {
            return Ok(At::new(NO_STATE, 0));
        }
        let u: Unit = typed::get(s, &keys::unit(w, c, q))?;
        require(u.status != 0, codes::NOT_FOUND, 3)?;
        let term =
            load::<UnitTerm>(s, &unit_term(w, c, q))?.ok_or(ExecError::Invariant("missing unit state entry time"))?;
        if u.state_index < self.terms.work_states || usize::from(u.state_index) >= self.machine.states.len() {
            return Err(ExecError::Invariant("invalid unit state index").into());
        }
        let grace = if term.term_end_ms == 0 {
            0
        } else {
            load::<ClassLife>(s, &class_life(w, c))?.unwrap_or_default().grace_ms
        };
        let sub = Subject { w, c, q, end: term.term_end_ms, grace };
        self.follow(s, sub, At::new(u.state_index, term.since_ms), now)
    }
    fn pair(&self, s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<(u8, Option<u8>), Fail> {
        let own = self.us(s, w, c, q, now)?.index;
        let ws = self.ws(s, w, now)?.index;
        Ok((own, self.shown(ws, own)))
    }
}

pub fn work_state_at(s: &dyn StateView, w: &B32, now: u64) -> Result<(u8, u64), Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok((NO_STATE, 0)) };
    let at = t.ws(s, w, now)?;
    Ok((at.index, at.since))
}
pub fn work_flags(s: &dyn StateView, w: &B32, now: u64) -> Result<u8, Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok(0) };
    Ok(t.flags(t.ws(s, w, now)?.index))
}
pub fn effective_root(s: &dyn StateView, w: &B32, now: u64) -> Result<B32, Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    if a.state_root == ZERO32 {
        return Ok(a.state_root);
    }
    let Some(terms) = load::<MachineTerms>(s, &machine_terms(w))? else { return Ok(a.state_root) };
    let (hash, ws) = match Table::read(s, w)? {
        Some(t) => (t.machine.machine_hash, t.ws(s, w, now)?.index),
        None => (ZERO32, NO_STATE),
    };
    Ok(Abi::tagged("6529.NftState.v2").bytes32(&hash).uint(ws.into()).uint(terms.bind_count.into()).hash())
}

pub fn unit_state_at(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<(u8, u64), Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok((NO_STATE, 0)) };
    let at = t.us(s, w, c, q, now)?;
    Ok((at.index, at.since))
}
pub fn unit_shows(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<u8, Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok(NO_STATE) };
    let (own, shown) = t.pair(s, w, c, q, now)?;
    Ok(shown.unwrap_or(own))
}
pub fn unit_flags(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<u8, Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok(0) };
    let (own, shown) = t.pair(s, w, c, q, now)?;
    Ok(t.flags(shown.unwrap_or(own)))
}
pub fn lien_exempt(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<bool, Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok(false) };
    let (own, shown) = t.pair(s, w, c, q, now)?;
    Ok(shown.is_none() && t.terms.self_block_mask & bit(own) != 0)
}

pub(super) fn renewal(
    s: &dyn StateView,
    t: &Table,
    w: &B32,
    c: u8,
    q: u64,
    now: u64,
) -> Result<Option<(u8, u8)>, Fail> {
    let at = t.us(s, w, c, q, now)?;
    require(t.flags(at.index) & VACANT == 0, 0x3811, 3)?;
    let end = load::<UnitTerm>(s, &unit_term(w, c, q))?.unwrap_or_default().term_end_ms;
    if end == 0 || now < end {
        return Ok(None);
    }
    for (i, e) in t.machine.transitions.iter().enumerate() {
        if e.trigger == 14 && t.terms.from_masks[i] & bit(at.index) != 0 {
            return Ok(Some((i as u8, e.to)));
        }
    }
    require(!t.machine.transitions.iter().any(|e| e.trigger == 12 && e.to == at.index), 0x3811, 3)?;
    Ok(None)
}
pub fn renew_target(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<Option<u8>, Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok(None) };
    Ok(renewal(s, &t, w, c, q, now)?.map(|(_, to)| to))
}
pub fn renew_clear(
    s: &dyn StateView,
    w: &B32,
    c: u8,
    q: u64,
    target: u8,
    now: u64,
    new_end: u64,
) -> Result<bool, Fail> {
    let Some(t) = Table::read(s, w)? else { return Ok(false) };
    if target < t.terms.work_states || target as usize >= t.machine.states.len() || new_end <= now {
        return Ok(false);
    }
    // No TERM_END edge can fall due before the new end, even with zero grace.
    let subject = Subject { w, c, q, end: new_end, grace: 0 };
    let read = t.follow(s, subject, At::new(target, now), new_end - 1)?;
    Ok(read.path & t.blocking() == 0)
}
