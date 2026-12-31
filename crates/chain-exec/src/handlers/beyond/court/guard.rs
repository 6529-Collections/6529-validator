use super::*;
use crate::handlers::nft_rights::{release, vault};
use chain_tx::nft_rights::Item;
use roles::records::{self as role, ClassLife, MachineTerms};

pub fn holder_units(s: &dyn StateView, w: &B32, p: &B32, code: u16, body: &Value) -> Result<(), Fail> {
    let b = Body::new(body);
    let check = |c, serial| -> Result<(), Fail> {
        require(serial > 0, 0x1004, 1)?;
        let u = typed::get::<Unit, _>(s, &keys::unit(w, c, serial))?;
        require(u.status == Unit::HELD && heirs::heir(s, &owner(s, &u.holder)?)?.0 == *p, 0x1004, 1)
    };
    if code == 0x184b {
        return check(b.byte(2), b.ms(3));
    }
    require(matches!(code, 0x1849 | 0x184a), 0x1004, 1)?;
    for row in b.list(if code == 0x1849 { 3 } else { 4 }) {
        let t = Body::new(row);
        check(t.byte(1), t.ms(2))?
    }
    Ok(())
}

fn reachable(s: &dyn StateView, w: &B32, c: u8, now: u64) -> Result<bool, Fail> {
    let Some(r) = effective(s, w, now)? else { return Ok(false) };
    if roles::work_flags(s, w, now)? & FINAL != 0 {
        return Ok(false);
    }
    let item = work(s, w)?;
    let cov = nft::covenant_of(s, w)?;
    let coll = nft::collection_of(s, &item)?;
    let present = r.party != 0 && authority::party(s, w, r.party, now)?.reference != ZERO32;
    Ok(present && r.may & 1 != 0
        || (9..=11).any(|k| {
            r.scope(k, c).is_some()
                && nft::in_force(&cov, coll.as_ref(), k, now).is_some_and(|power| power.holder != 7 || present)
        }))
}

pub fn anchored(s: &dyn StateView, w: &B32, c: u8, now: u64) -> Result<bool, Fail> {
    Ok(reachable(s, w, c, now)?
        || roles::blockable(s, w)?
        || role::load::<ClassLife>(s, &role::class_life(w, c))?
            .is_some_and(|life| life.term_ms != 0 || life.term_end_ms != 0)
        || fund::limited(s, w, c)?.1)
}

/// The earlier Decision record has no historical designation bit. It cannot
/// certify that a decision was never on the main stage. Such a decision is
/// ineligible for issuance into a class under reach.
pub fn network_guard(s: &dyn StateView, w: &B32, c: u8, decision: &B32, now: u64) -> Result<(), Fail> {
    if let Some(r) = effective(s, w, now)? {
        let class = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
        r.class_ok(c, &class)?;
    }
    if *decision == ZERO32 {
        return Ok(());
    }
    let terms = authority::terms(s, w)?;
    let machine = role::load::<MachineTerms>(s, &role::machine_terms(w))?.unwrap_or_default();
    let life = role::load::<ClassLife>(s, &role::class_life(w, c))?.unwrap_or_default();
    let under = Reach::get(s, w)?.is_some()
        || terms.features & (1 << 13) != 0
        || machine.reach_facts & 2 != 0
        || (machine.reach_facts & 4 != 0 && life.life_flags & 2 != 0)
        || (1..=16).contains(&life.renew_by)
        || life.life_flags & 4 != 0
        || fund::limited(s, w, c)?.0;
    require(!under || !crate::decisions::main_stage::marked(s, decision)?, 0x384e, 1)
}

pub fn guard_class(s: &dyn StateView, w: &B32, c: u8, class: &NftClass, cov: &Covenant, now: u64) -> Result<(), Fail> {
    if class.supply_rule == 4 {
        require(class.decision_id != ZERO32, 0x384e, 1)?;
        network_guard(s, w, c, &class.decision_id, now)?
    }
    let earn = role::load::<ClassLife>(s, &role::class_life(w, c))?.unwrap_or_default().earn_party;
    let mint = cov.powers.iter().find(|p| p.power == 1 && p.holder == 3).map_or(0, |p| p.reference[31]);
    for i in [earn, mint] {
        if i == 0 {
            continue;
        }
        let p = authority::party(s, w, i, now)?;
        if p.kind == 3 {
            network_guard(s, w, c, &p.reference, now)?
        }
    }
    Ok(())
}

pub(super) fn stop_key(w: &B32, c: u8, serial: u64, p: &B32) -> Vec<u8> {
    if serial == 0 {
        key(HOLDING_STOP, w).u8(c).b32(p).build()
    } else {
        subject_key(UNIT_STOP, w, c, serial)
    }
}

pub fn dormant_work(s: &dyn StateView, w: &B32) -> Result<u64, Fail> {
    Ok(2000 + 1000 * u64::from(Reach::get(s, w)?.is_some_and(|r| r.court_next != 0)))
}
pub fn stop_dormant(s: &dyn StateView, w: &B32, c: u8, serial: u64, p: &B32, now: u64) -> Result<u64, Fail> {
    let Some(r) = Reach::get(s, w)? else { return Ok(0) };
    if r.stops_use == 0 {
        return Ok(0);
    }
    if r.court_next != 0 {
        let t = Narrowing::load(s, &term_key(w, 1, 0))?.ok_or_else(corrupt)?;
        if t.field == 8 && t.ms <= now {
            return Ok(0);
        }
    }
    let who = if serial == 0 { owner(s, p)? } else { ZERO32 };
    let k = stop_key(w, c, serial, &who);
    Ok(match Stop::load(s, &k)? {
        Some(h) if h.c_until > now => {
            if serial != 0 {
                1
            } else {
                h.c_qty
            }
        }
        _ => 0,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Leave {
    Send,
    Burn,
    BurnPaid,
    Deliver,
    List,
    Encumber,
    Accept,
    Deposit,
    Export,
    ListLien,
    DeliverLien,
    LienClock,
    Withdraw,
}
/// Charge the court and state reads for one movement. A previous class
/// without an extension, a court or a machine keeps its original price.
#[allow(clippy::too_many_arguments)]
pub fn checked_leave(
    s: &dyn StateView,
    cx: &Cx<'_>,
    w: &B32,
    c: u8,
    serial: u64,
    p: &B32,
    q: u64,
    now: u64,
    act: Leave,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(&cx.params.rules) {
        return Ok(());
    }
    checked(s, cx, Item { work: *w, class: c, serial }, p, q, now, act, false).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
fn checked(
    s: &dyn StateView,
    cx: &Cx<'_>,
    i: Item,
    p: &B32,
    q: u64,
    now: u64,
    act: Leave,
    internal: bool,
) -> Result<usize, Fail> {
    use crate::handlers::{beyond::machine, nft_rights::identity};
    use chain_state::records::AccessError;
    let w = &i.work;
    let c = i.class;
    let item = typed::get::<Work, _>(s, &keys::work(w))?;
    let compose = match s.get(&keys::class_terms(w, c)).map_err(AccessError::State)? {
        Some(bytes) if identity::extended(&bytes) => identity::static_mask(&bytes)?.0,
        _ => 0,
    };
    if item.court == ZERO32 && item.state_root == ZERO32 && compose & 14 == 0 {
        // A plain parent can still carry an anchored unit from its work.
        let mut seen = 0;
        if i.serial > 0 && matches!(act, Leave::Send | Leave::Deliver | Leave::Deposit | Leave::Export | Leave::Accept)
        {
            walk(s, i, p, now, act, &mut seen, Some(cx))?;
            require(act != Leave::Deposit || internal || seen == 0, 0x3843, 1)?;
        }
        return Ok(seen);
    }
    let stop = if i.serial == 0 {
        item.court != ZERO32
    } else {
        let u = typed::get::<Unit, _>(s, &keys::unit(w, c, i.serial))?;
        u.flags & (COURT | FREEZE) != 0
    };
    if stop {
        cx.meter.add(1_000)?
    }
    if act != Leave::LienClock {
        let cost = machine::reading_ru(s, w, i.serial)?;
        cx.meter.add(if cost == 0 && compose & 2 != 0 { 5000 } else { cost })?;
        if !internal && matches!(act, Leave::Deposit | Leave::Export) {
            cx.meter.add(2000)?;
            if let Some(r) = Reach::get(s, w)? {
                let n = u64::from(r.court_next)
                    + (9..=11).filter_map(|k| r.scope(k, c)).map(|t| u64::from(t.next)).sum::<u64>();
                cx.meter.add(1000 * n)?;
            }
        }
    }
    check(s, i, p, q, now, act, internal)?;
    let mut seen = 0;
    if i.serial > 0 && matches!(act, Leave::Send | Leave::Deliver | Leave::Deposit | Leave::Export | Leave::Accept) {
        walk(s, i, p, now, act, &mut seen, Some(cx))?;
        require(act != Leave::Deposit || internal || seen == 0, 0x3843, 1)?;
    }
    Ok(seen)
}

#[allow(clippy::too_many_arguments)]
pub fn may_leave(
    s: &dyn StateView,
    w: &B32,
    c: u8,
    serial: u64,
    p: &B32,
    q: u64,
    now: u64,
    act: Leave,
) -> Result<(), Fail> {
    let item = Item { work: *w, class: c, serial };
    check(s, item, p, q, now, act, false)?;
    if serial > 0 && matches!(act, Leave::Send | Leave::Deliver | Leave::Deposit | Leave::Export | Leave::Accept) {
        let mut seen = 0;
        walk(s, item, p, now, act, &mut seen, None)?;
        require(act != Leave::Deposit || seen == 0, 0x3843, 1)?;
    }
    Ok(())
}

/// Maximum descendants to prepay for a delivery against this vault hash.
/// A narrowing can release candidates before the walk. Adding a child
/// or changing a child's contents invalidates the reservation's binding.
pub fn anchored_count(s: &dyn StateView, w: &B32, c: u8, serial: u64) -> Result<u64, Fail> {
    Ok(vault::candidates(s, Item { work: *w, class: c, serial })?.len() as u64)
}

pub(crate) fn refresh_hints(s: &dyn StateView, i: Item, u: &mut Unit, now: u64) -> Result<(), Fail> {
    if u.flags & HINTS != 0 {
        let h = Stop::load(s, &stop_key(&i.work, i.class, i.serial, &ZERO32))?.unwrap_or_default();
        if h.c_until <= now {
            u.flags &= !COURT;
        }
        if h.f_until <= now {
            u.flags &= !FREEZE;
        }
    }
    Ok(())
}

fn walk(
    s: &dyn StateView,
    item: Item,
    p: &B32,
    now: u64,
    act: Leave,
    seen: &mut usize,
    cx: Option<&Cx<'_>>,
) -> Result<(), Fail> {
    for child in vault::candidates(s, item)? {
        if anchored(s, &child.work, child.class, now)? {
            *seen += 1;
            require(*seen <= 32, 0x3843, 1)?;
            if let Some(cx) = cx {
                cx.meter.add(3000)?
            }
            require(act != Leave::Export && child.work == item.work, 0x3843, 1)?;
            check(s, child, p, 1, now, act, true)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn vault_change(
    s: &dyn StateView,
    cx: &Cx<'_>,
    parent: Item,
    i: Item,
    p: &B32,
    q: u64,
    now: u64,
    deposit: bool,
) -> Result<(), Fail> {
    if deposit {
        let terms = authority::terms(s, &parent.work)?;
        require(terms.profile == 0 || terms.features & (1 << 8) != 0, 0x3801, 1)?;
        let total = checked(s, cx, parent, p, 1, now, Leave::Deposit, true)?;
        let same = parent.work == i.work && i.serial != 0;
        let below = checked(s, cx, i, p, q, now, Leave::Deposit, same)?;
        let child = usize::from(same && anchored(s, &i.work, i.class, now)?);
        require(total + below + child <= 32, 0x3843, 1)?;
    } else {
        withdraw(s, cx, parent, i, p, now)?;
    }
    Ok(())
}

fn check(s: &dyn StateView, i: Item, p: &B32, q: u64, now: u64, act: Leave, internal: bool) -> Result<(), Fail> {
    use Leave::*;
    let (w, c, serial) = (&i.work, i.class, i.serial);
    if !internal && matches!(act, Deposit | Export) {
        require(!anchored(s, w, c, now)?, 0x3843, 1)?;
    }
    if act == Burn {
        let class = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
        if class.binding == 2 && release::still_bound(s, w, c, now)? {
            return Ok(());
        }
    }
    let who = if serial == 0 { owner(s, p)? } else { ZERO32 };
    if let Some(stop) = Stop::load(s, &stop_key(w, c, serial, &who))? {
        if serial != 0 || act == LienClock {
            require(stop.end(now) == now, 0x3842, 1)?;
        } else if !matches!(act, List | Encumber | Withdraw) && stop.floor(now) != 0 {
            let h = typed::get::<Holding, _>(s, &keys::holding(w, c, p))?;
            let leave = if act == Accept { 0 } else { q };
            require(h.quantity.saturating_sub(leave) >= stop.floor(now), 0x3842, 1)?;
        }
    }
    if matches!(act, Burn | BurnPaid | Withdraw | LienClock) {
        return Ok(());
    }
    let flags = if matches!(act, ListLien | DeliverLien) {
        roles::flags_of_lien(s, w, c, serial, now)?
    } else {
        roles::flags_of(s, w, c, serial, now)?
    };
    require(flags & 1 == 0 && (flags & 2 == 0 || !matches!(act, List | Deliver | ListLien | DeliverLien)), 0x3806, 1)
}

/// R2c permits exits for unaffected entries even under a held and stopped
/// top unit. A child under a parent cannot receive further deposits.
fn withdraw(s: &dyn StateView, cx: &Cx<'_>, mut parent: Item, entry: Item, p: &B32, now: u64) -> Result<(), Fail> {
    let subject = entry.serial != 0 && parent.work == entry.work && reachable(s, &entry.work, entry.class, now)?;
    if subject {
        checked(s, cx, entry, p, 1, now, Leave::Withdraw, true)?;
    }
    let mut stopped = false;
    for level in 0..2 {
        let u = typed::get::<Unit, _>(s, &keys::unit(&parent.work, parent.class, parent.serial))?;
        if subject || level != 0 || u.flags & (COURT | FREEZE) != 0 {
            cx.meter.add(1_000)?;
        }
        if u.flags & (COURT | FREEZE) != 0 {
            let key = stop_key(&parent.work, parent.class, parent.serial, &ZERO32);
            stopped |= Stop::load(s, &key)?.is_some_and(|h| h.end(now) > now);
        }
        if subject {
            require(!stopped, 0x3842, 1)?;
        }
        if u.status == Unit::HELD {
            let locked = u.flags & (Unit::LOCKS & !(COURT | FREEZE)) != 0;
            require(u.holder == *p && (!locked || stopped && !subject), 0x341a, 3)?;
            return require(!subject || level == 0, 0x341a, 3);
        }
        require(u.status == 5, 0x341a, 3)?;
        parent = vault::parent_of(s, parent, &u)?;
    }
    Err(corrupt())
}
