//! NF4.2. A cancellation signs the full stored grant, never its position.
//! All reads and writes here refer to one branch. No time-based background deletion.
use super::*;
use crate::typed::Principal;
use chain_tx::{hash::word_address, rules::Rules};

const HOLDING_BOOK: u16 = 0x1743;

/// Entry order is for display and deterministic compaction only.
/// A stored expired HOLDS entry still encumbers title until removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub entry: Grant,
    pub in_force: bool,
    pub usable: bool,
}

/// Physical list length, not the current limit, bounds reads after a parameter decrease.
pub fn snapshot(s: &dyn StateView, r: &Rules, item: Item, holder: B32, now: u64) -> Result<Vec<Row>, Fail> {
    require(book_profile(r), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    require(item.serial != 0, 0x010d, 3)?;
    require(holder == ZERO32, 0x010d, 4)?;
    let p = load(s, item, holder, None, true)?;
    Ok(p.book
        .entries
        .iter()
        .map(|&entry| {
            let in_force = p.live(&entry, now) && entry.from <= now;
            let usable = in_force && (entry.right != 3 || licensed(&p.work, now, 8 + entry.usage));
            Row { entry, in_force, usable }
        })
        .collect())
}

fn canonical(g: &Grant, unit: Option<&Unit>) -> bool {
    (1..=5).contains(&g.right)
        && g.grantee != ZERO32
        && g.from < g.end
        && g.may_end <= 1
        && (if g.right == 3 { g.usage <= 7 } else { g.usage == 0 })
        && match unit {
            None => g.epoch == 0 && g.mode == 3 && (1..=i64::MAX as u64).contains(&g.quantity),
            Some(u) => {
                g.quantity == 1
                    && g.epoch != 0
                    && g.epoch <= u.holder_count
                    && (g.mode == 3 || (g.mode == 1 && g.may_end == 1 && g.epoch != u32::MAX))
            }
        }
}

pub(super) fn validate(b: &Book, unit: Option<&Unit>, balance: &Holding) -> Result<(), Fail> {
    if b.entries.len() > 16 || !b.entries.iter().all(|g| canonical(g, unit)) {
        return Err(corrupt().into());
    }
    if let Some(u) = unit {
        if b.held != b.entries.iter().filter(|e| e.mode == 3).count() as u64
            || b.holds != 0
            || (u.flags & GRANTED != 0) != (b.held != 0)
        {
            return Err(corrupt().into());
        }
    } else {
        let total = b.entries.iter().try_fold(0u64, |n, g| n.checked_add(g.quantity)).ok_or_else(corrupt)?;
        if total != balance.granted
            || b.held > balance.locked
            || b.held < u64::from(b.holds)
            || (b.held == 0) != (b.holds == 0)
            || balance.locked.checked_add(total).is_none_or(|n| n > balance.quantity)
        {
            return Err(corrupt().into());
        }
    }
    Ok(())
}

// NF1 v1 stores wallet words. Never substitute a binding for a principal-keyed Holding.
pub(super) fn load(
    s: &dyn StateView,
    item: Item,
    holder: B32,
    terms: Option<(Work, NftClass)>,
    read_work: bool,
) -> Result<Position, Fail> {
    let Item { work: id, class: ci, serial } = item;
    let (family, unit, owner, balance, index) = if serial == 0 {
        require(holder != ZERO32 && word_address(&holder).is_none(), 0x010d, 4)?;
        let balance = typed::get::<Holding, _>(s, &keys::holding(&id, ci, &holder))?;
        let mut k = key(HOLDING_BOOK, &id);
        k.push(ci);
        k.extend(holder);
        (HOLDING_BOOK, None, holder, balance, k)
    } else {
        let mut k = key(UNIT_RIGHTS, &id);
        k.push(ci);
        k.extend(serial.to_be_bytes());
        let u = typed::get::<Unit, _>(s, &keys::unit(&id, ci, serial))?;
        require(u.status != 0, 0x1002, if terms.is_some() { 3 } else { 5 })?;
        let owner = u.holder;
        (UNIT_RIGHTS, Some(u), owner, Holding::default(), k)
    };
    let book = if let Some(raw) = get(s, &index)? {
        let b = Book::read_list(&raw, family).map_err(|_| corrupt())?;
        if b.entries.is_empty() && b.holds == 0 {
            return Err(corrupt().into());
        }
        b
    } else {
        Book::default()
    };
    validate(&book, unit.as_ref(), &balance)?;
    let (work, class) = match terms {
        Some(v) => v,
        None if unit.is_some() && !read_work => (Work::default(), NftClass::default()),
        None => (typed::get(s, &keys::work(&id))?, NftClass::default()),
    };
    Ok(Position { item, owner, unit, work, class, balance, book, family, index })
}

pub(super) fn commit(mut p: Position, s: &mut dyn StateWrite) -> Result<(), Fail> {
    let Item { work, class, serial } = p.item;
    if let Some(u) = &mut p.unit {
        p.book.held = p.book.entries.iter().filter(|g| g.mode == 3).count() as u64;
        if p.book.held == 0 {
            u.flags &= !GRANTED
        } else {
            u.flags |= GRANTED
        }
    }
    validate(&p.book, p.unit.as_ref(), &p.balance)?;
    if let Some(u) = p.unit {
        typed::put(s, &keys::unit(&work, class, serial), &u)?;
    } else {
        typed::put(s, &keys::holding(&work, class, &p.owner), &p.balance)?;
        typed::put(s, &keys::work(&work), &p.work)?;
    }
    save(s, &p.index, p.book.encode(p.family))
}

pub(super) fn resolve(s: &dyn StateView, body: &Value, recipient: B32) -> Result<B32, Fail> {
    match body.as_struct().and_then(|v| v.get(6)).and_then(Value::as_uint) {
        Some(1) => {
            let p = typed::get::<Principal, _>(s, &keys::principal(&recipient))?;
            require(matches!(p.kind, Principal::PERSON | Principal::SHARED) && p.counts_as_active(), 0x100f, 8)?;
            Ok(recipient)
        }
        Some(2) => {
            let address = word_address(&recipient).ok_or(Fail::field(0x3403, 8))?;
            crate::money::bound_to(s, &address)?.ok_or(Fail::field(0x3403, 8))
        }
        _ => Err(Fail::field(0x010a, 7)),
    }
}

fn remove(p: &mut Position, cx: &Cx<'_>, i: usize) -> Result<(), Fail> {
    let g = p.book.entries.remove(i);
    if p.unit.is_none() {
        p.balance.granted = p.balance.granted.checked_sub(g.quantity).ok_or_else(corrupt)?;
    }
    p.event(cx, 49, cx.header.principal, g.grantee, g.quantity, g.right.into());
    Ok(())
}

pub(super) fn append(p: &mut Position, t: u64, limit: u8, g: &Grant) -> Result<Option<usize>, Fail> {
    // A pool never reclaims expired entries during GRANT. They still consume quantity.
    let dead = if p.unit.is_some() { p.book.entries.iter().position(|e| !p.live(e, t)) } else { None };
    require(p.book.entries.len() - usize::from(dead.is_some()) < usize::from(limit).min(16), 0x3472, 0)?;
    if p.unit.is_none() {
        p.balance.granted = p.balance.granted.checked_add(g.quantity).ok_or_else(corrupt)?;
    }
    Ok(dead)
}

pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let r = &cx.params.rules;
    let who = cx.header.principal;
    let t = cx.block.time_ms;
    // Signer resolution already verifies current binding and the applicable MONEY policy.
    let signer = typed::get::<Principal, _>(s, &keys::principal(&who))?;
    let (wallet, member) = match cx.signer {
        Signer::Wallet { address } if signer.kind == Principal::PERSON => (address_word(address), false),
        Signer::Member { address } if code == END && signer.kind == Principal::SHARED => (address_word(address), true),
        _ => return Err(Fail::field(0x1004, 0)),
    };
    require(who != ZERO32 && wallet == cx.header.key_id && signer.counts_as_active(), 0x1004, 0)?;
    let heir = |id: B32| id == who || signer.merged_from.contains(&id);
    match parse_book(code, body)? {
        Action::Grant(item, mut g) => {
            require(
                r.joint_version() == 19 || (r.joint_version() == 20 && r.joint_19()),
                chain_tx::codes::UNKNOWN_VERSION,
                0,
            )?;
            let work = typed::get::<Work, _>(s, &keys::work(&item.work))?;
            require(work.status != 0, 0x1002, 1)?;
            let class = typed::get::<NftClass, _>(s, &keys::nft_class(&item.work, item.class))?;
            require(matches!(class.numbering, 1 | 2), 0x1002, 2)?;
            require((class.numbering == numbering::NONE) == (item.serial == 0), 0x341a, 3)?;
            require(work.status == Work::OPEN, 0x3410, 1)?;
            require(work.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
            require(g.end > t && g.end - t <= r.max_grant_ms, 0x3478, 9)?;
            let current = if r.private_identity_class() {
                let (effective, mask) = binding_and_mask(s, cx, &item.work, item.class, &class)?;
                require(mask & (1u8 << g.right) == 0, 0x3470, 5)?;
                effective
            } else {
                class.binding
            };
            if g.right == 3 {
                require(licensed(&work, t, 8 + g.usage), 0x3470, 6)?
            }
            g.grantee = resolve(s, body, g.grantee)?;
            require(!heir(g.grantee), 0x3408, 8)?;
            vote::admit(current, g.right, g.mode)?;
            let placing = locks::placement(cx, &class, current);
            require(g.mode != 3 || placing.may_hold, 0x348d, 10)?;
            let mut p = load(s, item, who, Some((work, class)), false)?;
            if let Some(u) = &p.unit {
                require(
                    u.status == Unit::HELD
                        && u.holder == wallet
                        && (placing.ignore_mark || u.flags & Unit::UNPLACED == 0),
                    0x341a,
                    3,
                )?;
                require(u.seed_state != 1, 0x345d, 3)?;
                if g.mode == 3 {
                    require(locks::title_flags(cx, u) & (Unit::LOCKS & !GRANTED) == 0, 0x341a, 3)?;
                    locks::encumber(s, cx, item, &wallet, g.quantity)?;
                }
                require(
                    !p.book.entries.iter().any(|e| e.right == g.right && e.usage == g.usage && p.live(e, t)),
                    0x3471,
                    5,
                )?;
                if g.right == 4 && u.flags & LOCKED != 0 {
                    locks::check_vote(s, cx, item, u)?;
                }
                require(u.holder_count != 0 && (g.mode == 3 || u.holder_count != u32::MAX), 0x341a, 3)?;
                g.epoch = u.holder_count;
            } else {
                require(p.balance.quantity - p.balance.locked - p.balance.granted >= g.quantity, 0x3405, 4)?;
                g.epoch = 0;
            }
            g.from = t;
            if let Some(i) = append(&mut p, t, r.max_grants_per_unit, &g)? {
                cx.meter.add(display_replacement_work())?;
                remove(&mut p, cx, i)?;
            }
            // A HOLDS grant passed ENCUMBER. Other grants make no stop
            // check and leave even a live stop's hints alone.
            if let Some(u) = p.unit.as_mut().filter(|_| g.mode == 3) {
                u.flags = locks::title_flags(cx, u);
            }
            p.book.entries.push(g);
            p.event(cx, 48, who, g.grantee, g.quantity, u128::from(g.right) * 256 + u128::from(g.mode));
            commit(p, s)
        }
        Action::End(item, holder, g) => {
            let mut p = load(s, item, holder, None, false)?;
            let i = p.book.entries.iter().position(|e| *e == g).ok_or(Fail::field(0x1002, 5))?;
            if !heir(g.grantee) {
                let owner = if p.unit.is_some() { !member && p.owner == wallet } else { !member && heir(p.owner) };
                let burned = !member && p.unit.as_ref().is_some_and(|u| u.status == Unit::BURNED);
                if !burned {
                    require(owner, 0x1004, 5)?;
                    require(g.may_end == 1 || !p.live(&g, t), 0x3473, 5)?;
                }
            }
            remove(&mut p, cx, i)?;
            commit(p, s)
        }
        _ => Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0)),
    }
}

// Called only from the numbered static IDENTITY burn path after ownership,
// class binding and vault checks. An independent lock never qualifies.
// The actor is the signing address of NF1 BURN, not a principal surrender.
pub(crate) fn burn_grants(s: &mut dyn StateWrite, cx: &Cx<'_>, u: &mut Unit, item: Item) -> Result<(), Fail> {
    let Signer::PreIdentity { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    require(
        book_profile(&cx.params.rules)
            && item.serial != 0
            && u.holder == address_word(address)
            && u.status == Unit::HELD
            && locks::title_flags(cx, u) & !Unit::PRIMARY_PENDING == GRANTED
            && u.lock_ref == ZERO32
            && u.vault_hash == ZERO32,
        0x341a,
        3,
    )?;
    let mut k = key(UNIT_RIGHTS, &item.work);
    k.push(item.class);
    k.extend(item.serial.to_be_bytes());
    let b = get(s, &k)?.ok_or_else(corrupt)?;
    let book = Book::read_list(&b, UNIT_RIGHTS).map_err(|_| corrupt())?;
    validate(&book, Some(u), &Holding::default())?;
    if book.entries.iter().any(|g| g.mode == 3 && g.right == 4) {
        return Err(corrupt().into());
    }
    // List validation caps count at 16 even if a later rule lowered the opening limit.
    cx.meter.add(display_replacement_work() * book.entries.len() as u64)?;
    for g in book.entries {
        u.history_root = nft::event_root(
            &u.history_root,
            49,
            cx.block.time_ms,
            cx.tx_id,
            &u.holder,
            &g.grantee,
            nft::class_quantity(item.class, g.quantity),
            g.right.into(),
        );
    }
    u.flags &= !GRANTED;
    save(s, &k, None)
}

pub(in crate::handlers) fn court_strip(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    item: Item,
    holder: &B32,
    grantee: &B32,
) -> Result<(), Fail> {
    let p = load(s, item, *holder, None, false)?;
    strip_position(s, cx, p, grantee)
}

pub(super) fn strip_position(s: &mut dyn StateWrite, cx: &Cx<'_>, mut p: Position, grantee: &B32) -> Result<(), Fail> {
    let i = p.book.entries.iter().position(|e| e.mode == 3 && e.grantee == *grantee).ok_or(Fail::field(0x1002, 0))?;
    remove(&mut p, cx, i)?;
    commit(p, s)
}
