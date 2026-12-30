//! Check every named subject before using authority. Only a batch fired
//! by someone other than the holder can skip an ineligible subject.
use super::*;
use std::collections::BTreeMap;
use write::Move;

#[derive(Clone, Copy)]
pub(super) enum Origin<'a> {
    Signed(&'a Value),
    Engine(&'a B32),
}

fn owner(s: &dyn StateView, u: &Unit) -> Result<Option<B32>, Fail> {
    if u.status != Unit::HELD {
        return Ok(None);
    }
    let Some(address) = word_address(&u.holder) else { return Ok(None) };
    let Some(p) = money::bound_to(s, &address)? else { return Ok(None) };
    Ok(Some(heirs::heir(s, &p)?.0))
}

pub fn holder_units(s: &dyn StateView, w: &B32, p: &B32, code: u16, value: &Value) -> Result<(), Fail> {
    require(code == STATE_FIRE, codes::NOT_AUTHORIZED_FOR_OBJECT, 1)?;
    let x = body::fire(value)?;
    require(x.work == *w && x.class != 0 && !x.serials.is_empty(), codes::NOT_AUTHORIZED_FOR_OBJECT, 8)?;
    for q in x.serials {
        let u: Unit = typed::get(s, &keys::unit(w, x.class, q))?;
        require(owner(s, &u)? == Some(*p), codes::NOT_AUTHORIZED_FOR_OBJECT, 8)?;
    }
    Ok(())
}

struct Target {
    q: u64,
    from: u8,
    unit: Unit,
}
struct Batch {
    selected: Vec<Target>,
    skipped: Vec<u64>,
    read_court: bool,
}

fn charge_narrowing(s: &dyn StateView, cx: &Cx<'_>, w: &B32) -> Result<(), Fail> {
    if court::records::Reach::get(s, w)?.is_some_and(|r| r.court_next != 0) {
        cx.meter.add(1_000)?;
    }
    Ok(())
}

fn usable(s: &dyn StateView, cx: &Cx<'_>, t: &Table, x: &Fire, holder: bool) -> Result<Batch, Fail> {
    let now = cx.block.time_ms;
    let i = x.transition as usize;
    // Check existence and custody before the work condition. No approval
    // is spent when a batch has no eligible subject.
    let mut eligible = Vec::new();
    let mut skipped = Vec::new();
    for (n, &q) in x.serials.iter().enumerate() {
        let u: Unit = typed::get(s, &keys::unit(&x.work, x.class, q))?;
        let err = |code| Reject::field(code, 8, n as u32 + 1);
        if u.status == 0 {
            return Err(err(codes::NOT_FOUND).into());
        }
        if u.status != Unit::HELD && (holder || !matches!(u.status, Unit::PENDING | VAULTED)) {
            if holder || x.serials.len() == 1 {
                return Err(err(0x341a).into());
            }
            skipped.push(q);
        } else {
            eligible.push((n, q, u));
        }
    }
    require(x.class == 0 || !eligible.is_empty(), 0x341a, 8)?;
    let ws = t.ws(s, &x.work, now)?;
    let when = t.terms.while_masks[i];
    require(when == 0 || when & bit(ws.index) != 0, 0x3455, 4)?;
    let matches = |state: u8, since: u64, n: usize| {
        t.terms.from_masks[i] & bit(state) != 0
            && (x.expect == NO_STATE || x.expect == state)
            && x.since.get(n).is_none_or(|time| *time == since)
    };
    let mut selected = Vec::new();
    let mut read_court = false;
    if x.class == 0 {
        require(matches(ws.index, ws.since, 0), 0x3454, 4)?;
        return Ok(Batch { selected, skipped, read_court });
    }
    let mut unused = 0;
    for (n, q, u) in eligible {
        let err = |code| Reject::field(code, 8, n as u32 + 1);
        let at = t.us(s, &x.work, x.class, q, now)?;
        let reason = if !matches(at.index, at.since, n) {
            0x3454
        } else {
            let check = t.terms.edge_flags[i] != 0;
            if check && u.status == Unit::HELD && u.flags & 0x20 != 0 {
                cx.meter.add(2_000)?;
                if !read_court {
                    charge_narrowing(s, cx, &x.work)?;
                    read_court = true;
                }
            }
            if !check || roles::unit_live(s, &x.work, x.class, q, now)? {
                selected.push(Target { q, from: at.index, unit: u });
                continue;
            }
            unused += 1;
            0x3807
        };
        if holder || x.serials.len() == 1 {
            return Err(err(reason).into());
        }
        skipped.push(q);
    }
    if selected.is_empty() {
        let code = if unused == skipped.len() { 0x3807 } else { 0x3454 };
        return Err(Fail::field(code, 8));
    }
    skipped.sort_unstable();
    Ok(Batch { selected, skipped, read_court })
}

fn facts(s: &dyn StateView, cx: &Cx<'_>, e: &Transition, batch: &mut Batch) -> Result<(), Fail> {
    let mut groups = BTreeMap::new();
    let mut keep = Vec::new();
    for target in batch.selected.drain(..) {
        let u = &target.unit;
        let met = if u.status != Unit::HELD || u.holder == ZERO32 {
            false
        } else if e.trigger == 2 {
            cx.block.time_ms.saturating_sub(u.acquired_ms) >= e.arg
        } else if let Some(b) = groups.get(&u.holder) {
            *b
        } else {
            cx.meter.add(4_000)?;
            let in_group = match owner(s, u)? {
                Some(p) => authority::member(s, cx, &e.reference, e.arg as u32, &p)?,
                None => false,
            };
            groups.insert(u.holder, in_group);
            in_group
        };
        if met {
            keep.push(target)
        } else {
            batch.skipped.push(target.q)
        }
    }
    require(!keep.is_empty(), 0x3455, 8)?;
    batch.selected = keep;
    batch.skipped.sort_unstable();
    Ok(())
}

fn holder_checks(s: &dyn StateView, cx: &Cx<'_>, x: &Fire, t: &Table, batch: &Batch) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let to = t.machine.transitions[x.transition as usize].to;
    let vacant = t.flags(to) & VACANT != 0;
    if !vacant && t.terms.self_block_mask & bit(to) != 0 && t.shown(t.ws(s, &x.work, now)?.index, to).is_none() {
        return Ok(());
    }
    for target in &batch.selected {
        let u = &target.unit;
        let allowed = if vacant { 0x860 } else { 0x861 };
        require(u.flags & !allowed == 0, 0x341a, 8)?;
        if vacant && u.flags & 0x60 != 0 {
            cx.meter.add(1_000)?;
            court::may_leave(s, &x.work, x.class, target.q, &u.holder, 1, now, court::Leave::Burn)?;
        }
    }
    Ok(())
}

fn firer(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Work,
    x: &Fire,
    e: &Transition,
    origin: Origin<'_>,
    batch: &mut Batch,
) -> Result<(), Fail> {
    let w = &x.work;
    let now = cx.block.time_ms;
    let value = match origin {
        Origin::Signed(v) => v,
        Origin::Engine(object) => {
            require(e.trigger == 7, 0x3803, 9)?;
            let p = authority::party(s, w, e.arg as u8, now)?;
            return require(
                p.kind == 7 && p.reference[31] != 0 && derived_id(w, u64::from(p.reference[31]), 0x1b40) == *object,
                0x3803,
                9,
            );
        }
    };
    if !matches!(e.trigger, 4 | 7) {
        authority::own(value, 9)?;
    }
    match e.trigger {
        1 => require(now >= e.arg, 0x3455, 4),
        2 | 6 => facts(s, cx, e, batch),
        3 => holder_units(s, w, &cx.header.principal, STATE_FIRE, value),
        4 => authority::authorize_fire(s, cx, w, Who::Holder(6), value, batch.selected.iter().map(|t| t.q)),
        5 => {
            cx.meter.add(3_000)?;
            let r: typed::ResultRecord = typed::get(s, &keys::result(&e.reference, x.result))?;
            require(
                x.result >= e.arg && r.status == crate::decisions::RESULT_DECIDED && r.settled_height != 0,
                0x3455,
                4,
            )
        }
        7 => {
            let who = match authority::party(s, w, e.arg as u8, now)?.kind {
                7 => return Err(Fail::field(0x3803, 9)),
                4 => {
                    if !batch.read_court {
                        charge_narrowing(s, cx, w)?;
                    }
                    court::court_may(s, w, 5, now)?;
                    Who::Court
                }
                _ => Who::Party(e.arg as u8),
            };
            authority::authorize_fire(s, cx, w, who, value, batch.selected.iter().map(|t| t.q))
        }
        8 | 9 => {
            let p = if e.trigger == 8 { a.creators.first().copied().unwrap_or(ZERO32) } else { a.controller };
            require(heirs::acts_for(s, cx.params, &cx.header.principal, &p)?, codes::NOT_AUTHORIZED_FOR_OBJECT, 1)
        }
        _ => Err(Fail::field(0x3453, 4)),
    }
}

pub(super) fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &Fire, origin: Origin<'_>) -> Result<(), Fail> {
    let w = &x.work;
    let now = cx.block.time_ms;
    let a = work(s, cx, w, Work::OPEN)?;
    if a.state_root != ZERO32 {
        preflight(cx)?;
    }
    let mut t = Table::read(s, w)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    cx.meter.add(t.reading_cost(x.serials.len() as u64))?;
    let e = t.machine.transitions.get(x.transition as usize).ok_or(Fail::field(codes::NOT_FOUND, 4))?;
    require((e.from < t.terms.work_states) == (x.class == 0), 0x3453, 2)?;
    require((1..=9).contains(&e.trigger), 0x3453, 4)?;
    require(e.trigger == 5 || x.result == 0, 0x3453, 5)?;
    if matches!(e.trigger, 3 | 4 | 7 | 8 | 9) {
        require(word_u64(&e.reference).is_some_and(|time| time <= now), 0x3455, 4)?;
    }
    let holder = e.trigger == 3
        || e.trigger == 4 && nft::covenant_of(s, w)?.powers.iter().any(|p| p.power == 6 && p.holder == 4);
    let mut batch = usable(s, cx, &t, x, holder)?;
    firer(s, cx, &a, x, e, origin, &mut batch)?;
    if holder {
        holder_checks(s, cx, x, &t, &batch)?;
    }
    let to = e.to;
    let mut cost = 2_500 * (batch.selected.len() as u64).saturating_sub(1);
    if !batch.skipped.is_empty() {
        cost += 500;
    }
    let vacant = t.flags(to) & VACANT != 0;
    if x.class != 0 && load::<ClassLife>(s, &class_life(w, x.class))?.is_some_and(|l| vacant || l.term_on_state == to) {
        cost += 1_000;
    }
    cx.meter.add(cost)?;
    let change = |from| Move { from, to, since: now, transition: Some(x.transition) };
    if x.class == 0 {
        let from = t.ws(s, w, now)?.index;
        return change(from).work(s, cx, w, &mut t);
    }
    for target in batch.selected {
        change(target.from).unit(s, cx, w, x.class, target.q, Some(&t))?;
        if t.flags(to) & VACANT != 0 {
            roles::vacate(s, cx, w, x.class, target.q, now)?;
        } else {
            roles::term_start(s, w, x.class, target.q, to, now)?;
        }
    }
    if !batch.skipped.is_empty() {
        let mut a = typed::get::<Work, _>(s, &keys::work(w))?;
        let mut skipped = (batch.skipped.len() as u32).to_be_bytes().to_vec();
        for q in &batch.skipped {
            skipped.extend_from_slice(&q.to_be_bytes());
        }
        let n = u64::from(x.transition) * 256 + batch.skipped.len() as u64;
        a.provenance_root =
            nft::event_root(&a.provenance_root, 89, now, cx.tx_id, &cx.header.principal, &keccak256(&skipped), n, 0);
        typed::put(s, &keys::work(w), &a)?;
    }
    Ok(())
}

pub fn fire_as(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    w: &B32,
    c: u8,
    q: u64,
    transition: u8,
    account: &B32,
) -> Result<bool, Fail> {
    cx.meter.add(15_700)?;
    if (c == 0) != (q == 0) {
        return Ok(false);
    }
    let x = Fire {
        work: *w,
        class: c,
        transition,
        result: 0,
        expect: NO_STATE,
        since: vec![],
        serials: if c == 0 { vec![] } else { vec![q] },
    };
    // A failed hook cannot take down the enclosing account payment or
    // leave a partial write. A missing witness still stops execution.
    let mut pending = Overlay::new(&*s);
    match apply(&mut pending, cx, &x, Origin::Engine(account)) {
        Ok(()) => {
            for (k, v) in pending.into_diff() {
                match v {
                    Some(bytes) => s.set(&k, bytes),
                    None => s.delete(&k),
                }
                .map_err(AccessError::State)?;
            }
            Ok(true)
        }
        Err(Fail::Rule(r)) if r.code != codes::WORK_EXHAUSTED => Ok(false),
        Err(e) => Err(e),
    }
}
