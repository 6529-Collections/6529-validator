//! A claim issues one unpaid unit to the signing wallet. A state-based
//! award belongs to its source serial, even after the awarded unit burns.
use super::super::court;
use super::*;
use crate::{handlers::market, money, signer::Signer};
use chain_tx::nft_ops::{self as no, numbering};

// checked_issue already read the work fields. Pay only for the next
// unit's fields and the additional lookup in a multi-position reading.
fn read_next(s: &dyn StateView, cx: &Cx, w: &B32, seen: &mut u64) -> Result<(), Fail> {
    let before = machine::reading_units_ru(s, w, *seen)?;
    *seen += 1;
    let total = machine::reading_units_ru(s, w, *seen)?;
    cx.meter.add(total.saturating_sub(before))
}

fn available(
    s: &dyn StateView,
    cx: &Cx,
    w: &B32,
    c: u8,
    serial: u64,
    l: &ClassLife,
    seen: &mut u64,
) -> Result<bool, Fail> {
    let now = cx.block.time_ms;
    if serial == 0 || l.life_flags & 1 != 0 {
        return Ok(false);
    }
    let u = unit(s, w, c, serial, 2)?;
    if u.status == Unit::BURNED {
        return Ok(true);
    }
    let t = load::<UnitTerm>(s, &unit_term(w, c, serial))?.unwrap_or_default();
    if t.flags & life::OUT != 0 || (t.term_end_ms != 0 && now > t.term_end_ms.saturating_add(l.grace_ms)) {
        return Ok(true);
    }
    read_next(s, cx, w, seen)?;
    let (own, _) = machine::unit_state_at(s, w, c, serial, now)?;
    if own == 255 {
        return Ok(false);
    }
    let m = load::<Machine>(s, &keys::nft_machine(w))?.ok_or(ExecError::Invariant("missing earned unit machine"))?;
    Ok(m.states.get(own as usize).is_some_and(|state| state.flags & 8 != 0))
}

#[allow(clippy::too_many_arguments)]
fn qualify(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    l: &ClassLife,
    body: &Value,
    source: u64,
) -> Result<(Vec<u8>, B32), Fail> {
    let p = &cx.header.principal;
    let now = cx.block.time_ms;
    if matches!(l.earn_kind, 1 | 3) {
        authority::own(body, 5)?;
    }
    if matches!(l.earn_kind, 1 | 2) {
        ensure(source == 0, 0x380e, 4)?;
    }
    cx.meter.add(18_000)?;
    let mut seen = 0;
    let reference = match l.earn_kind {
        1 => {
            let v = u32::try_from(l.earn_arg).map_err(|_| Fail::field(0x380e, 2))?;
            ensure(authority::member(s, cx, &l.earn_ref, v, p)?, 0x380e, 2)?;
            l.earn_ref
        }
        2 => {
            let party = authority::party(s, w, l.earn_party, now)?;
            ensure(matches!(party.kind, 2 | 3 | 5 | 8), 0x3802, 2)?;
            authority::authorize(s, cx, w, Who::Party(l.earn_party), 0x1808, body, 5)?;
            if party.kind == 3 {
                cx.meter.add(2_000)?;
                court::network_guard(s, w, c, &party.reference, now)?;
            }
            party.reference
        }
        3 => {
            cx.meter.add(2_000)?;
            let k = l.earn_class;
            let u = unit(s, w, k, source, 4)?;
            ensure(u.status == Unit::HELD && life::owns(s, cx, &u.holder)?, 0x1004, 4)?;
            read_next(s, cx, w, &mut seen)?;
            let (own, since) = machine::unit_state_at(s, w, k, source, now)?;
            ensure(own != 255 && own == l.earn_state && u.acquired_ms <= since, 0x380e, 4)?;
            let id = market::unit_id(w, k, source);
            let key = earned_mark(w, c, &id);
            ensure(!exists(s, &key)?, 0x380f, 4)?;
            return Ok((key, id));
        }
        _ => return Err(Fail::field(0x380e, 2)),
    };
    let merged = heirs::merged_from(s, p)?;
    for identity in std::iter::once(p).chain(&merged) {
        if let Some(mark) = load::<EarnedMark>(s, &earned_mark(w, c, identity))? {
            ensure(available(s, cx, w, c, mark.serial, l, &mut seen)?, 0x380f, 3)?;
        }
    }
    Ok((earned_mark(w, c, p), reference))
}

pub(super) fn claim(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    p: B32,
    source: u64,
    body: &Value,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    ensure(p == cx.header.principal, 0x1004, 3)?;
    let a = work(s, cx, w, Work::OPEN)?;
    let mut cl = class(s, w, c)?;
    ensure(cl.supply_rule == 7, 0x380e, 2)?;
    let cov = nft::covenant_of(s, w)?;
    let coll = nft::collection_of(s, &a)?;
    ensure(
        nft::in_force(&cov, coll.as_ref(), no::power::MINT, now).is_some() && work_flags(s, w, now)? & 32 == 0,
        0x3412,
        1,
    )?;
    ensure(cl.closes_ms == 0 || now < cl.closes_ms, 0x3414, 2)?;
    let next = add(cl.minted, 1)?;
    ensure(next <= no::MAX_QUANTITY && (cl.cap == 0 || next <= cl.cap), 0x3402, 2)?;
    let seed = script_ready(s, w, &a, c, &cl)?;
    checked_issue(s, cx, w, c, 1, now, false)?;
    let l = load::<ClassLife>(s, &class_life(w, c))?.ok_or(Fail::field(0x380e, 2))?;
    let (key, reference) = qualify(s, cx, w, c, &l, body, source)?;
    cx.meter.add(9_000)?;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x1004, 3)) };
    ensure(money::bound_to(s, address)? == Some(p), 0x1004, 3)?;
    let recipient = nft::holder_of(address);
    let numbered = cl.numbering != numbering::NONE;
    let serial = if numbered { next } else { 0 };
    if numbered {
        ensure(matches!(cl.numbering, numbering::AT_MINT | 3), 0x341d, 2)?;
        ensure(!exists(s, &keys::unit(w, c, serial))?, 0x3402, 2)?;
    }
    if let Some(terms) = &seed {
        cx.meter.add(5_000)?;
        if terms.facts & 5 != 0 {
            let pr = typed::get::<Principal, _>(s, &keys::principal(&p))?;
            if terms.facts & 1 != 0 {
                cx.meter.add(1_000 * u64::from(pr.wallets))?;
            }
            if terms.facts & 4 != 0 && !matches!(pr.status, Principal::MERGING | Principal::MERGED) {
                cx.meter.add(3_000 * (1 + pr.merged_from.len() as u64))?;
            }
        }
        if terms.facts & 16 != 0 {
            cx.meter.add(1_000)?;
        }
        let mint = no::NftMint {
            work_id: *w,
            class_index: c,
            mints: vec![no::MintEntry { recipient_kind: no::recipient::ADDRESS, recipient, quantity: 1 }],
            ..Default::default()
        };
        nft::works::seed::commit(s, cx, &mint, terms, serial, 1, &[true])?;
    }
    // Keep any collective approval that authorization recorded on this root.
    let mut a = typed::get::<Work, _>(s, &keys::work(w))?;
    event(cx, &mut a.provenance_root, 87, &p, &reference, c.into(), 0);
    let mut h = nft::Holder::read(s, w, c, &a, &recipient)?;
    if nft::lots::active(&cl, now) {
        nft::lots::acquire(&mut h.holding, vec![], 1, 0)?;
    }
    h.acquire(1, now, 0)?;
    let (primary, reads) = nft::creator_side(s, &recipient, &a, cx.params.heirs)?;
    cx.meter.add(cx.params.prices().read() * reads)?;
    let n = nft::class_quantity(c, 1);
    if numbered {
        let mut u = Unit {
            holder: recipient,
            status: Unit::HELD,
            acquired_ms: now,
            holder_count: 1,
            flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
            seed_state: u8::from(seed.is_some()),
            mint_ref: reference,
            ..Default::default()
        };
        event(cx, &mut u.history_root, nft::event::MINTED, &recipient, &ZERO32, n, 0);
        typed::put(s, &keys::unit(w, c, serial), &u)?;
    } else {
        if primary {
            h.holding.primary_qty = add(h.holding.primary_qty, 1)?;
        }
        event(cx, &mut a.provenance_root, nft::event::MINTED, &recipient, &ZERO32, n, 0);
    }
    cl.minted = next;
    h.write_class(s, w, c, &a, &cl)?;
    typed::put(s, &keys::nft_class(w, c), &cl)?;
    typed::put(s, &keys::work(w), &a)?;
    noted_issue(s, cx, w, c, 1, serial, now, false)?;
    save(s, &key, &EarnedMark { serial })
}
