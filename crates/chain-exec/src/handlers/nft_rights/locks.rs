//! NF4 numbered locks. This record is distinct from the E120 rehearsal.
use super::*;
use crate::typed::Principal;
use chain_tx::hash::word_address;

use chain_state::keys::{family::UNIT_HOLD, unit_hold};

pub(super) struct Placement {
    pub may_hold: bool,
    pub ignore_mark: bool,
}

/// E-U applies to grants and locks. A returned mint keeps its mark for
/// later placement even while a cap or a release lets the owner use it.
pub(super) fn placement(_cx: &Cx<'_>, class: &NftClass, current: u8) -> Placement {
    if identity::capped_trial(class, &_cx.params.rules) || super::gate::enabled(class, &_cx.params.rules) {
        return Placement { may_hold: true, ignore_mark: true };
    }
    Placement {
        may_hold: matches!(current, binding::FREE | binding::IDENTITY) && class.schedule_steps == 0,
        ignore_mark: class.binding == binding::IDENTITY && current == binding::FREE,
    }
}

/// The court owns bits 5 and 6. Only a dated stop can refuse a new
/// encumbrance. Neither hint prevents releasing an existing one.
pub(crate) fn title_flags(_cx: &Cx<'_>, u: &Unit) -> u16 {
    if chain_tx::actions::active(_cx.params) {
        return u.flags & !crate::handlers::beyond::court::HINTS;
    }
    u.flags
}

pub(super) fn encumber(s: &dyn StateView, cx: &Cx<'_>, i: Item, wallet: &B32, q: u64) -> Result<(), Fail> {
    use crate::handlers::beyond::court::{checked_leave, Leave};
    if chain_tx::actions::active(cx.params) {
        checked_leave(s, cx, &i.work, i.class, i.serial, wallet, q, cx.block.time_ms, Leave::Encumber)?;
    }
    Ok(())
}

// An unnamed time lock must never grant votes or an early release.
fn record(s: &dyn StateView, id: &B32) -> Result<Hold, Fail> {
    let b = get(s, &unit_hold(id))?.ok_or(Fail::field(0x1002, 1))?;
    let mut r = read(&b, UNIT_HOLD).map_err(|_| corrupt())?;
    require(r.u8().map_err(|_| corrupt())? == 1, 0x1002, 1)?;
    let h = Hold {
        owner: r.b32().map_err(|_| corrupt())?,
        item: Item {
            work: r.b32().map_err(|_| corrupt())?,
            class: r.u8().map_err(|_| corrupt())?,
            serial: r.u64().map_err(|_| corrupt())?,
        },
        quantity: r.u64().map_err(|_| corrupt())?,
        party: r.b32().map_err(|_| corrupt())?,
        votes: r.u8().map_err(|_| corrupt())?,
        reference: r.b32().map_err(|_| corrupt())?,
        until: r.u64().map_err(|_| corrupt())?,
        made: r.u64().map_err(|_| corrupt())?,
    };
    r.finish().map_err(|_| corrupt())?;
    if h.owner == ZERO32
        || h.owner == h.party
        || h.item.serial == 0
        || h.quantity != 1
        || h.item.work == ZERO32
        || h.item.class == 0
        || h.votes > 1
        || (h.votes == 1 && h.party == ZERO32)
        || h.until <= h.made
    {
        return Err(corrupt().into());
    }
    Ok(h)
}

fn encoded(h: &Hold) -> Vec<u8> {
    let mut b = header(UNIT_HOLD);
    b.push(1);
    b.extend(h.owner);
    b.extend(h.item.work);
    b.push(h.item.class);
    b.extend(h.item.serial.to_be_bytes());
    b.extend(h.quantity.to_be_bytes());
    b.extend(h.party);
    b.push(h.votes);
    b.extend(h.reference);
    b.extend(h.until.to_be_bytes());
    b.extend(h.made.to_be_bytes());
    b
}

// A hold placed under a cap or after release may still carry its mint's mark.
// Pair and remove the hold without changing that mark or rereading terms.
fn paired(u: &Unit, id: &B32, cx: &Cx<'_>) -> bool {
    u.status == Unit::HELD
        && title_flags(cx, u) & Unit::LOCKS == LOCKED
        && (u.flags & Unit::UNPLACED == 0 || release_enabled(&cx.params.rules))
        && *id != ZERO32
        && u.lock_ref == *id
}

/// Only the canonical votes flag can exclude a VOTE grant. The time merely
/// enables release, not automatic deletion.
pub(super) fn check_vote(s: &dyn StateView, cx: &Cx<'_>, item: Item, u: &Unit) -> Result<(), Fail> {
    if !lock_profile(&cx.params.rules, LOCK) {
        return Err(Fail::field(0x3476, 5));
    }
    cx.meter.add(cx.params.prices().read())?;
    let h = record(s, &u.lock_ref)?;
    if !paired(u, &u.lock_ref, cx) || h.item != item {
        return Err(corrupt().into());
    }
    require(h.votes == 0, 0x3476, 5)?;
    Ok(())
}

fn release(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, u: &mut Unit, item: Item, actor: B32) -> Result<(), Fail> {
    require(paired(u, &id, cx), 0x341a, 3)?;
    u.flags &= !LOCKED;
    u.lock_ref = ZERO32;
    u.history_root = nft::event_root(
        &u.history_root,
        51,
        cx.block.time_ms,
        cx.tx_id,
        &actor,
        &id,
        nft::class_quantity(item.class, 1),
        0,
    );
    save(s, &unit_hold(&id), None)
}

/// The parent checks the binding in force, title and the paired lock bit.
/// The same one-read budget as a grant cleanup suffices, never both.
pub(crate) fn burn(s: &mut dyn StateWrite, cx: &Cx<'_>, u: &mut Unit, item: Item) -> Result<(), Fail> {
    let Signer::PreIdentity { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    let actor = address_word(address);
    require(lock_profile(&cx.params.rules, UNLOCK) && u.holder == actor && u.vault_hash == ZERO32, 0x341a, 3)?;
    let id = u.lock_ref;
    let h = record(s, &id)?;
    require(h.item == item && h.votes == 0, 0x341a, 3)?;
    cx.meter.add(display_replacement_work())?;
    release(s, cx, id, u, item, actor)
}

fn resolve_party(s: &dyn StateView, body: &Value, locker: B32) -> Result<B32, Fail> {
    match body.as_struct().and_then(|v| v.get(4)).and_then(Value::as_uint) {
        Some(0) if locker == ZERO32 => Ok(ZERO32),
        Some(1) => {
            let p = typed::get::<Principal, _>(s, &keys::principal(&locker))?;
            require(matches!(p.kind, Principal::PERSON | Principal::SHARED) && p.counts_as_active(), 0x100f, 6)?;
            Ok(locker)
        }
        Some(2) => {
            let a = word_address(&locker).ok_or(Fail::field(0x3403, 6))?;
            crate::money::bound_to(s, &a)?.ok_or(Fail::field(0x3403, 6))
        }
        _ => Err(Fail::field(0x010a, 5)),
    }
}

pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let r = &cx.params.rules;
    let who = cx.header.principal;
    let t = cx.block.time_ms;
    let p = typed::get::<Principal, _>(s, &keys::principal(&who))?;
    let wallet = match cx.signer {
        Signer::Wallet { address } if p.kind == Principal::PERSON => address_word(address),
        Signer::Member { address } if code == UNLOCK && p.kind == Principal::SHARED => address_word(address),
        _ => return Err(Fail::field(0x1004, 0)),
    };
    require(who != ZERO32 && p.counts_as_active() && wallet == cx.header.key_id, 0x1004, 0)?;
    let represents = |id: B32| id != ZERO32 && (id == who || p.merged_from.contains(&id));
    match parse_lock(code, body)? {
        Action::Lock { item, quantity, locker, until, votes, reference } => {
            let work = typed::get::<Work, _>(s, &keys::work(&item.work))?;
            require(work.status != 0, 0x1002, 1)?;
            let class = typed::get::<NftClass, _>(s, &keys::nft_class(&item.work, item.class))?;
            require(matches!(class.numbering, 1 | 2), 0x1002, 2)?;
            require(class.numbering == numbering::AT_MINT, 0x341a, 3)?;
            require(work.status == Work::OPEN, 0x3410, 1)?;
            require(work.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
            require(until > t && until - t <= r.max_lock_ms, 0x3478, 7)?;
            let party = resolve_party(s, body, locker)?;
            require(!represents(party), 0x3408, 6)?;
            let current = effective_binding(s, cx, &item.work, item.class, &class)?;
            require(current != binding::IDENTITY || votes == 0, 0x348d, 2)?;
            let placing = placement(cx, &class, current);
            require(placing.may_hold, 0x341a, 2)?;
            let mut pos = book::load(s, item, who, Some((work, class)), false)?;
            let u = pos.unit.as_ref().ok_or_else(corrupt)?;
            require(
                u.status == Unit::HELD
                    && u.holder == wallet
                    && title_flags(cx, u) & Unit::LOCKS == 0
                    && (placing.ignore_mark || u.flags & Unit::UNPLACED == 0)
                    && u.lock_ref == ZERO32,
                0x341a,
                3,
            )?;
            require(u.seed_state != 1, 0x345d, 3)?;
            encumber(s, cx, item, &wallet, quantity)?;
            require(votes == 0 || !pos.book.entries.iter().any(|g| g.right == 4 && pos.live(g, t)), 0x3476, 8)?;
            let id = ids::object_id(cx.tx_id, 0, UNIT_HOLD);
            let k = unit_hold(&id);
            require(get(s, &k)?.is_none(), 0x1003, 0)?;
            pos.event(cx, 50, who, party, quantity, until.into());
            let u = pos.unit.as_mut().ok_or_else(corrupt)?;
            u.flags = title_flags(cx, u) | LOCKED;
            u.lock_ref = id;
            typed::put(s, &keys::unit(&item.work, item.class, item.serial), u)?;
            save(s, &k, Some(encoded(&Hold { owner: who, item, quantity, party, votes, reference, until, made: t })))
        }
        Action::Unlock(id) => {
            if chain_tx::actions::active(cx.params) && crate::handlers::beyond::roles::unlock_vote(s, cx, &id)? {
                return Ok(());
            }
            let h = record(s, &id)?;
            if !represents(h.party) {
                require(represents(h.owner), 0x1004, 1)?;
                require(t >= h.until, 0x3475, 1)?;
            }
            let k = keys::unit(&h.item.work, h.item.class, h.item.serial);
            let mut u = typed::get::<Unit, _>(s, &k)?;
            release(s, cx, id, &mut u, h.item, who)?;
            typed::put(s, &k, &u)?;
            Ok(())
        }
        _ => Err(Fail::field(chain_tx::codes::UNKNOWN_OP, 0)),
    }
}

pub(in crate::handlers) fn court_strip(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    item: Item,
    id: &B32,
    holder: &B32,
) -> Result<(), Fail> {
    let h = record(s, id)?;
    let k = keys::unit(&item.work, item.class, item.serial);
    let mut u = typed::get::<Unit, _>(s, &k)?;
    require(
        h.item == item && u.status == Unit::HELD && u.holder == *holder && u.flags & LOCKED != 0 && u.lock_ref == *id,
        0x1002,
        0,
    )?;
    u.flags &= !LOCKED;
    u.lock_ref = ZERO32;
    u.history_root = nft::event_root(
        &u.history_root,
        51,
        cx.block.time_ms,
        cx.tx_id,
        &cx.header.principal,
        id,
        nft::class_quantity(item.class, 1),
        0,
    );
    typed::put(s, &k, &u)?;
    save(s, &unit_hold(id), None)
}
