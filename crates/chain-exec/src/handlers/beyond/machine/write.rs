//! A timed edge stores its due time. A signed or engine edge stores the
//! block time. Both keep the existing history, including any authority use.
use super::*;

fn frozen_at(a: &Work, now: u64) -> Option<u64> {
    (a.mutability == 2 && a.next_mutability == 1 && a.next_mutability_ms != 0 && a.next_mutability_ms <= now)
        .then_some(a.next_mutability_ms)
}

pub(super) struct Move {
    pub from: u8,
    pub to: u8,
    pub since: u64,
    pub transition: Option<u8>,
}

impl Move {
    fn note(&self, cx: &Cx<'_>, root: &B32) -> B32 {
        let (kind, v) = match self.transition {
            Some(n) => (35, u128::from(n)),
            None => (88, u128::from(self.since)),
        };
        let n = u64::from(self.from) * 256 + u64::from(self.to);
        nft::event_root(root, kind, cx.block.time_ms, cx.tx_id, &cx.header.principal, &ZERO32, n, v)
    }

    pub(super) fn work(&self, s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, t: &mut Table) -> Result<(), Fail> {
        let mut a = typed::get::<Work, _>(s, &keys::work(w))?;
        if t.terms.content_state == NO_STATE {
            if let Some(time) = frozen_at(&a, cx.block.time_ms) {
                t.terms.content_state = t.ws(s, w, time)?.index;
            }
        }
        t.machine.work_state = self.to;
        t.terms.work_since_ms = self.since;
        a.state_root = state_root(&t.machine);
        a.provenance_root = self.note(cx, &a.provenance_root);
        t.write(s, w)?;
        typed::put(s, &keys::work(w), &a)?;
        Ok(())
    }

    pub(super) fn unit(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        w: &B32,
        c: u8,
        q: u64,
        t: Option<&Table>,
    ) -> Result<(), Fail> {
        let key = keys::unit(w, c, q);
        let mut u = typed::get::<Unit, _>(s, &key)?;
        if let Some(t) = t {
            let k = unit_term(w, c, q);
            let mut term = load::<UnitTerm>(s, &k)?.ok_or(ExecError::Invariant("missing unit state entry time"))?;
            if term.content_state == NO_STATE {
                let a = typed::get::<Work, _>(s, &keys::work(w))?;
                if let Some(time) = frozen_at(&a, cx.block.time_ms) {
                    let own = t.us(s, w, c, q, time)?.index;
                    // A previous work firing may already have overwritten
                    // the state that applied at the freeze.
                    let work_state =
                        if t.terms.content_state != NO_STATE { t.terms.content_state } else { t.ws(s, w, time)?.index };
                    term.content_state = t.shown(work_state, own).unwrap_or(own);
                }
            }
            u.state_index = self.to;
            term.since_ms = self.since;
            save(s, &k, &term)?;
        }
        u.history_root = self.note(cx, &u.history_root);
        typed::put(s, &key, &u)?;
        Ok(())
    }
}

fn settle(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8, q: u64, strict: bool) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let mut table = Table::read(s, w)?;
    if c == 0 {
        if strict {
            require(exists(s, &machine_terms(w))?, codes::NOT_FOUND, 1)?;
        }
        if let Some(t) = &mut table {
            let at = t.ws(s, w, now)?;
            if at.index != NO_STATE && at.index != t.machine.work_state {
                let change = Move { from: t.machine.work_state, to: at.index, since: at.since, transition: None };
                return change.work(s, cx, w, t);
            }
        }
        return require(!strict, 0x3454, 1);
    }
    let life = load::<ClassLife>(s, &class_life(w, c))?;
    if strict {
        require(life.is_some() || exists(s, &machine_terms(w))?, codes::NOT_FOUND, 2)?;
    }
    let u = typed::get::<Unit, _>(s, &keys::unit(w, c, q))?;
    require(u.status != 0, codes::NOT_FOUND, 3)?;
    require(u.status != Unit::BURNED, 0x341a, 3)?;
    let term = load::<UnitTerm>(s, &unit_term(w, c, q))?.unwrap_or_default();
    let end = term.term_end_ms.saturating_add(life.unwrap_or_default().grace_ms);
    let mark = term.flags & 1 == 0 && term.term_end_ms != 0 && now > end;
    let at = match &table {
        Some(t) => Some(t.us(s, w, c, q, now)?),
        None => None,
    };
    if let Some(at) = at.filter(|x| x.index != NO_STATE && x.index != u.state_index) {
        let change = Move { from: u.state_index, to: at.index, since: at.since, transition: None };
        change.unit(s, cx, w, c, q, table.as_ref())?;
    } else if mark {
        let change = Move { from: u.state_index, to: u.state_index, since: end, transition: None };
        change.unit(s, cx, w, c, q, None)?;
    } else {
        return require(!strict, 0x3454, 3);
    }
    // A term-end edge can become due during grace. An unrelated settler
    // must never extinguish the holder's remaining time to renew.
    if mark {
        cx.meter.add(2_000)?;
        roles::unit_gone(s, w, c, q, now)?;
    }
    Ok(())
}
pub fn state_settle(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8, q: u64) -> Result<(), Fail> {
    work(s, cx, w, Work::OPEN)?;
    settle(s, cx, w, c, q, true)
}
pub fn freeze_lazy(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8, q: u64) -> Result<(), Fail> {
    settle(s, cx, w, c, q, false)
}

pub fn renew_edge(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8, q: u64) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let Some(t) = Table::read(s, w)? else { return Ok(()) };
    if let Some((edge, to)) = clock::renewal(s, &t, w, c, q, now)? {
        let from = t.us(s, w, c, q, now)?.index;
        Move { from, to, since: now, transition: Some(edge) }.unit(s, cx, w, c, q, Some(&t))?;
    }
    Ok(())
}
