//! Field declarations and updates, including the first crossing of each mark.
use super::*;

pub fn fields_hash(specs: &[Spec]) -> B32 {
    let mut a = Abi::tagged("6529.NftFields.v1").uint(64).uint(specs.len() as u128);
    for v in specs {
        a = a
            .uint(v.scope.into())
            .uint(v.kind.into())
            .uint(v.flags.into())
            .bytes32(&int_word(v.min))
            .bytes32(&int_word(v.max))
            .bytes32(&int_word(v.start))
            .uint(v.max_step)
            .uint(v.min_gap_ms.into())
            .uint(v.stale_ms.into())
            .uint(v.writer.into())
            .uint(v.fallback.into())
            .uint(v.reset_by.into())
            .uint(v.mark_count.into());
        for m in v.marks {
            a = a.bytes32(&int_word(m));
        }
        a = a.bytes32(&v.name_hash);
    }
    a.hash()
}

pub fn bare_root() -> B32 {
    Abi::tagged("6529.NftState.v2").bytes32(&ZERO32).uint(255).uint(0).hash()
}

pub(super) fn declare(s: &mut dyn StateWrite, cx: &Cx, w: &B32, fields: Vec<Spec>) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let mut a = work(s, cx, w, Work::DRAFT)?;
    ensure(now < a.expires_ms, 0x3424, 1)?;
    ensure(heirs::acts_for(s, &cx.params.rules, &cx.header.principal, &a.maker)?, 0x1004, 1)?;
    ensure(a.class_count == 0 && (a.state_root == ZERO32 || a.state_root == bare_root()), 0x3456, 1)?;
    let t = authority::terms(s, w)?;
    ensure(t.features & (1 << 11) != 0, 0x3801, 1)?;
    for (j, f) in fields.iter().enumerate() {
        for i in [f.writer, f.fallback, f.reset_by] {
            if i != 0 && !t.parties.get(usize::from(i) - 1).is_some_and(|p| !matches!(p.kind, 4 | 7)) {
                return Err(Reject::field(0x3802, 2, j as u32 + 1).into());
            }
        }
    }
    if fields.iter().any(|v| v.flags & 1 != 0) {
        let terms = MachineTerms { content_state: 255, ..Default::default() };
        save(s, &machine_terms(w), &terms)?;
        a.state_root = bare_root();
    } else if a.state_root != ZERO32 {
        remove(s, &machine_terms(w))?;
        a.state_root = ZERO32;
    }
    a.accepted = 0;
    let hash = fields_hash(&fields);
    save(s, &work_fields(w), &WorkFields { fields_hash: hash, fields })?;
    event(cx, &mut a.provenance_root, 45, &cx.header.principal, &hash, 3, 0);
    typed::put(s, &keys::work(w), &a)?;
    Ok(())
}

fn next_value(spec: &Spec, role: u8, old: i128, value: i128, hash: B32) -> Result<i128, Fail> {
    if role == 3 {
        return Ok(spec.start);
    }
    ensure((spec.min..=spec.max).contains(&value), 0x380a, 6)?;
    ensure(spec.max_step == 0 || old.abs_diff(value) <= spec.max_step, 0x380a, 6)?;
    match spec.kind {
        1 => ensure(value >= old, 0x380a, 6)?,
        2 => ensure(value <= old, 0x380a, 6)?,
        3 | 4 => {}
        5 => {
            ensure(value == 0, 0x380a, 6)?;
            ensure(hash != ZERO32, 0x380a, 7)?;
        }
        _ => return Err(ExecError::Invariant("unknown field type").into()),
    }
    Ok(value)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    body: &Value,
    index: u8,
    c: u8,
    q: u64,
    role: u8,
    value: i128,
    hash: B32,
    expect: u64,
) -> Result<(), Fail> {
    let a = work(s, cx, w, Work::OPEN)?;
    let now = cx.block.time_ms;
    let f = load::<WorkFields>(s, &work_fields(w))?.ok_or(Fail::field(0x1002, 2))?;
    let spec = f.fields.get(usize::from(index)).ok_or(Fail::field(0x1002, 2))?;
    ensure((spec.scope == 1) == (q == 0), 0x380a, 3)?;
    if q != 0 {
        let u = unit(s, w, c, q, 4)?;
        ensure(matches!(u.status, Unit::HELD | Unit::PENDING | 5), 0x341a, 4)?;
    }
    read_states(s, cx, &a, w, u64::from(q != 0))?;
    ensure(work_flags(s, w, now)? & (1 << 5) == 0, 0x3806, 1)?;
    let key = field_value(w, index, c, q);
    let mut old = load::<FieldValue>(s, &key)?.unwrap_or(FieldValue {
        value: spec.start,
        written_ms: a.born_ms,
        ..Default::default()
    });
    ensure(old.count == expect, 0x380b, 8)?;
    let age = sub(now, old.written_ms)?;
    ensure(age >= spec.min_gap_ms, 0x380a, 8)?;
    let writer = match role {
        1 => spec.writer,
        2 if age >= spec.stale_ms => spec.fallback,
        3 => spec.reset_by,
        _ => 0,
    };
    ensure(writer != 0, 0x380a, 5)?;
    authority::authorize(s, cx, w, Who::Party(writer), 0x1805, body, 9)?;
    let p = authority::party(s, w, writer, now)?;
    let next = next_value(spec, role, old.value, value, hash)?;
    // Settle with the old marks and times, before committing this write.
    if a.state_root != ZERO32 && a.state_root != bare_root() {
        machine::freeze_lazy(s, cx, w, c, q)?;
    }
    old.written_by = p.reference;
    old.value = next;
    old.hash = hash;
    old.written_ms = now;
    old.count = add(old.count, 1)?;
    for (j, &m) in spec.marks.iter().take(spec.mark_count.into()).enumerate() {
        let reached = if spec.kind == 1 { next >= m } else { next <= m };
        if reached && old.mark_ms[j] == 0 {
            old.mark_ms[j] = now;
        }
    }
    save(s, &key, &old)?;
    if q == 0 {
        if spec.flags & 1 != 0 {
            let k = machine_terms(w);
            let mut t = load::<MachineTerms>(s, &k)?.ok_or(ExecError::Invariant("binding field without terms"))?;
            t.bind_count = add(t.bind_count, 1)?;
            save(s, &k, &t)?;
        }
        note(s, cx, w, 84, &cx.header.principal, &hash, index.into(), next as u128)
    } else {
        if spec.flags & 1 != 0 {
            let k = unit_term(w, c, q);
            let mut t = load::<UnitTerm>(s, &k)?.unwrap_or(UnitTerm { content_state: 255, ..Default::default() });
            t.bind_count = t.bind_count.checked_add(1).ok_or_else(overflow)?;
            save(s, &k, &t)?;
        }
        let mut u = unit(s, w, c, q, 4)?;
        event(cx, &mut u.history_root, 84, &cx.header.principal, &hash, index.into(), next as u128);
        typed::put(s, &keys::unit(w, c, q), &u)?;
        Ok(())
    }
}

pub fn accept(s: &dyn StateView, w: &B32, _now: u64) -> Result<(), Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    let t = authority::terms(s, w)?;
    let fields = load::<WorkFields>(s, &work_fields(w))?.unwrap_or_default();
    let mut numbered = false;
    let mt = load::<MachineTerms>(s, &machine_terms(w))?;
    let has_terms = mt.is_some();
    let mt = mt.unwrap_or_default();
    for p in t.parties.iter().filter(|p| p.kind == 5) {
        if let Some(l) = load::<ClassLife>(s, &class_life(w, p.class_index))? {
            ensure(l.term_ms == 0 || l.grid_ms != 0 || l.term_end_ms != 0, 0x3802, 1)?;
        }
    }
    ensure(t.features & (1 << 13) != 0 || mt.freezing.iter().all(|f| f.firer_kind == 3), 0x3801, 1)?;
    let needs_unit = fields.fields.iter().any(|f| f.scope == 2)
        || has_terms
            && load::<Machine>(s, &keys::nft_machine(w))?.is_some_and(|m| m.states.len() > usize::from(mt.work_states));
    if needs_unit {
        for c in 1..=a.class_count {
            if class(s, w, c)?.numbering > 1 {
                numbered = true;
                break;
            }
        }
        ensure(numbered, 0x3453, 1)?;
    }
    Ok(())
}

pub fn draft_refused(s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    for c in 1..=a.class_count {
        remove(s, &class_life(w, c))?;
    }
    remove(s, &machine_terms(w))?;
    remove(s, &work_fields(w))
}
