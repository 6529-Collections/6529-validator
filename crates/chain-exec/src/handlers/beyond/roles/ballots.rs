//! A ballot is an approval of one exact act. Voting locks title and
//! consuming the ballot is part of the action's own write set.
use super::super::court;
use super::*;
use crate::{handlers::market, meter::Meter, money, typed::Holding};
use chain_state::keys::KeyBuilder;
use chain_tx::{
    hash::{address_word, word_address},
    ids,
    nft_ops::numbering,
    nft_rights::Grant,
    schema::Reader,
};

mod pooled;
pub(super) use pooled::burn_pooled;
pub use pooled::{pooled_strip, pooled_vote_lock, pooled_vote_quantity};
const VOTE_LOCK: u16 = 1 << 11;
const MAX_BALLOTS: usize = 16;

fn base(a: &NftClass, l: &ClassLife, now: u64) -> Result<u64, Fail> {
    if l.term_ms != 0 || l.term_end_ms != 0 {
        return l.alive(now);
    }
    [a.burned, l.out_live, a.pending_qty, a.excluded_qty].into_iter().try_fold(a.minted, sub)
}

pub(super) fn open(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, act: B32, serial: u64) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let a = work(s, cx, w, Work::OPEN)?;
    let p = authority::party(s, w, i, now)?;
    let c = p.class_index;
    let cl = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
    ensure(p.kind == 5 && cl.numbering != 0, 0x3802, 2)?;
    read_states(s, cx, &a, w, u64::from(cl.numbering != numbering::NONE))?;
    ensure(work_flags(s, w, now)? & 32 == 0, 0x3806, 1)?;
    let mut l = load::<ClassLife>(s, &class_life(w, c))?.unwrap_or_default();
    l.fold(now);
    if cl.numbering == numbering::NONE {
        ensure(serial == 0, 0x3807, 4)?;
        let owner = pooled::anchor(s, &cx.header.principal)?;
        let balance = typed::get::<Holding, _>(s, &keys::holding(w, c, &owner))?;
        ensure(balance.quantity > 0, 0x3405, 4)?;
        cx.meter.add(1_000)?;
        let book = load::<VoteBook>(s, &vote_book(w, c, &owner))?.unwrap_or_default();
        if a.court != ZERO32 {
            cx.meter.add(court::dormant_work(s, w)?)?;
        }
        let silent = pooled::silent(s, &a, w, c, &owner, now)?;
        let carried = if now < book.until_ms { book.carried } else { 0 };
        ensure(
            balance.quantity.saturating_sub(silent) > carried && (l.term_end_ms == 0 || now < l.term_end_ms),
            0x3807,
            4,
        )?;
    } else {
        let u = typed::get::<Unit, _>(s, &keys::unit(w, c, serial))?;
        ensure(life::owns(s, cx, &u.holder)?, 0x3807, 4)?;
        if u.flags & (1 << 5) != 0 {
            cx.meter.add(court::dormant_work(s, w)?)?;
        }
        ensure(unit_live(s, w, c, serial, now)?, 0x3807, 4)?;
    }
    let count = base(&cl, &l, now)?;
    ensure(count > 0, 0x3809, 1)?;
    let mut end = add(now, p.ms)?;
    let mut use_end = add(end, p.ms)?;
    if l.grid_ms != 0 {
        let cutoff = add(now, l.grid_ms - (sub(now, l.grid_anchor_ms)? % l.grid_ms) - 1)?;
        end = end.min(cutoff);
        use_end = use_end.min(cutoff);
    }
    let id = ids::object_id(cx.tx_id, 0, 0x1b07);
    let b = Ballot {
        work_id: *w,
        class_index: c,
        party: i,
        act_hash: act,
        opened_by: cx.header.principal,
        open_ms: now,
        end_ms: end,
        use_end_ms: use_end,
        base_max: count.max(p.serial).max(l.seats),
        pass_bps: p.a,
        quorum_bps: p.b,
        ..Default::default()
    };
    save(s, &ballot(&id), &b)?;
    note(s, cx, w, 81, &b.opened_by, &act, c.into(), end.into())
}

pub fn ballot_use(s: &mut dyn StateWrite, w: &B32, i: u8, id: &B32, act: &B32, now: u64) -> Result<(), Fail> {
    let key = ballot(id);
    let mut b = load::<Ballot>(s, &key)?.ok_or(Fail::field(0x3805, 1))?;
    ensure(
        b.work_id == *w && b.party == i && b.act_hash == *act && b.used_ms == 0 && b.yes > 0 && now <= b.use_end_ms,
        0x3805,
        1,
    )?;
    let c = b.class_index;
    let cl = class(s, w, c)?;
    let mut l = load::<ClassLife>(s, &class_life(w, c))?.unwrap_or_default();
    l.fold(now);
    let p = authority::party(s, w, i, now)?;
    ensure(p.kind == 5 && p.class_index == c, 0x3805, 1)?;
    let n = u128::from(base(&cl, &l, now)?.max(b.base_max).max(l.seats).max(p.serial));
    let yes = u128::from(b.yes) * 10_000;
    let voted = u128::from(b.yes) + u128::from(b.no);
    let pass = u128::from(b.pass_bps);
    let early = yes >= pass * n;
    let at_end = now >= b.end_ms && voted * 10_000 >= u128::from(b.quorum_bps) * n && yes >= pass * voted;
    ensure(n != 0 && (early || at_end), 0x3805, 1)?;
    b.used_ms = now;
    save(s, &key, &b)
}

fn existing(s: &dyn StateView, id: &B32) -> Result<Ballot, Fail> {
    load::<Ballot>(s, &ballot(id))?.ok_or_else(|| ExecError::Invariant("vote references a missing ballot").into())
}

fn prune(s: &dyn StateView, book: &mut VoteBook, now: u64) -> Result<(), Fail> {
    let mut active = Vec::new();
    for id in &book.ballots {
        let b = existing(s, id)?;
        if b.used_ms == 0 && now < b.end_ms {
            active.push(*id);
        }
    }
    book.ballots = active;
    Ok(())
}

fn hold(s: &dyn StateView, id: &B32, w: &B32, c: u8, q: u64) -> Result<UnitHold, Fail> {
    load::<UnitHold>(s, &keys::unit_hold(id))?
        .filter(|h| {
            h.kind == 4
                && h.work == *w
                && h.reference == *w
                && h.class == c
                && h.serial == q
                && h.party == ZERO32
                && h.votes == 0
        })
        .ok_or_else(|| ExecError::Invariant("inconsistent vote lock").into())
}

fn numbered(
    s: &mut dyn StateWrite,
    cx: &Cx,
    b: &Ballot,
    id: &B32,
    serial: u64,
    i: u32,
    narrowed: &mut bool,
) -> Result<(), Fail> {
    let w = &b.work_id;
    let c = b.class_index;
    let now = cx.block.time_ms;
    let p = cx.header.principal;
    cx.meter.add(3_000)?;
    let mut u = unit(s, w, c, serial, 4)?;
    ensure(u.status == Unit::HELD && u.flags & !0x861 == 0 && life::owns(s, cx, &u.holder)?, 0x341a, 4)?;
    ensure(u.seed_state != 1, 0x345d, 4)?;
    if u.flags & (1 << 5) != 0 {
        let cost = if *narrowed { 2_000 } else { court::dormant_work(s, w)? };
        cx.meter.add(cost)?;
        *narrowed = true;
    }
    ensure(unit_live(s, w, c, serial, now)?, 0x3807, 4)?;
    let key = vote_book(w, c, &market::unit_id(w, c, serial));
    let mut book = load::<VoteBook>(s, &key)?.unwrap_or_default();
    ensure(!book.ballots.contains(id), 0x3809, 4)?;
    if book.ballots.len() == MAX_BALLOTS || book.voter != p {
        cx.meter.add(1_000 * book.ballots.len() as u64)?;
        prune(s, &mut book, now)?;
    }
    ensure(book.ballots.len() < MAX_BALLOTS && (book.voter == p || book.ballots.is_empty()), 0x3809, 4)?;
    let mut lock = if u.flags & VOTE_LOCK == 0 {
        u.flags |= VOTE_LOCK;
        u.lock_ref = ids::object_id(cx.tx_id, i, 0x1740);
        book.hold_id = u.lock_ref;
        UnitHold { kind: 4, work: *w, class: c, serial, quantity: 1, reference: *w, made: now, ..Default::default() }
    } else {
        ensure(u.lock_ref == book.hold_id, 0x341a, 4)?;
        hold(s, &u.lock_ref, w, c, serial)?
    };
    lock.owner = p;
    lock.until = lock.until.max(b.end_ms);
    book.quantity = 1;
    book.voter = p;
    book.until_ms = lock.until;
    book.ballots.push(*id);
    save(s, &keys::unit_hold(&book.hold_id), &lock)?;
    save(s, &key, &book)?;
    typed::put(s, &keys::unit(w, c, serial), &u)?;
    Ok(())
}

pub(super) fn vote(s: &mut dyn StateWrite, cx: &Cx, id: &B32, side: u8, q: u64, serials: Vec<u64>) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let k = ballot(id);
    let mut b = load::<Ballot>(s, &k)?.ok_or(Fail::field(0x1002, 1))?;
    let w = b.work_id;
    let c = b.class_index;
    let p = cx.header.principal;
    let a = work(s, cx, &w, Work::OPEN)?;
    ensure(now < b.end_ms && b.used_ms == 0, 0x3809, 1)?;
    let vk = ballot_vote(id, &p);
    let mut v = load::<BallotVote>(s, &vk)?.unwrap_or_default();
    ensure(v.quantity == 0 || v.side == side, 0x3809, 2)?;
    let cl = class(s, &w, c)?;
    let l = load::<ClassLife>(s, &class_life(&w, c))?.unwrap_or_default();
    let count = if cl.numbering == numbering::NONE {
        ensure(q > 0, 0x3405, 3)?;
        ensure(l.term_end_ms == 0 || now < l.term_end_ms, 0x3807, 3)?;
        pooled::cast(s, cx, &a, &b, id, add(v.quantity, q)?)?;
        q
    } else {
        ensure(!serials.is_empty(), 0x341a, 4)?;
        cx.meter.add(1_000)?;
        read_states(s, cx, &a, &w, serials.len() as u64)?;
        let mut narrowed = false;
        for (i, &serial) in serials.iter().enumerate() {
            numbered(s, cx, &b, id, serial, i as u32, &mut narrowed)?;
        }
        serials.len() as u64
    };
    v.quantity = add(v.quantity, count)?;
    v.side = side;
    v.voted_ms = now;
    let tally = if side == 1 { &mut b.yes } else { &mut b.no };
    *tally = add(*tally, count)?;
    b.base_max = b.base_max.max(base(&cl, &l, now)?);
    save(s, &k, &b)?;
    save(s, &vk, &v)?;
    note(s, cx, &w, 82, &p, id, nft::class_quantity(c, count), side.into())
}

/// Before the vote deadline remove exactly the votes that lost their
/// backing. The tally, side and timestamp remain public after settlement.
fn reduce(s: &mut dyn StateWrite, book: &VoteBook, voter: &B32, now: u64, limit: Option<u64>) -> Result<(), Fail> {
    for id in &book.ballots {
        let mut b = existing(s, id)?;
        if b.used_ms != 0 || now >= b.end_ms {
            continue;
        }
        let key = ballot_vote(id, voter);
        let mut v = load::<BallotVote>(s, &key)?.ok_or(ExecError::Invariant("missing vote for an active ballot"))?;
        let delta = limit.map_or(1, |n| v.quantity.saturating_sub(n));
        if delta != 0 {
            v.quantity = sub(v.quantity, delta)?;
            let tally = if v.side == 1 { &mut b.yes } else { &mut b.no };
            *tally = sub(*tally, delta)?;
            save(s, &key, &v)?;
            save(s, &ballot(id), &b)?;
        }
    }
    Ok(())
}

// Require headroom for the largest VoteBook before reading it. Charge
// only the book and the ballot entries that the reduction reads.
fn book_work(meter: &Meter) -> Result<(), Fail> {
    let limit = 1_000 + 2_000 * MAX_BALLOTS as u64;
    if meter.max_work().saturating_sub(meter.ru_used()) < limit {
        return meter.add(limit);
    }
    meter.add(1_000)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn gone(
    s: &mut dyn StateWrite,
    w: &B32,
    c: u8,
    q: u64,
    now: u64,
    burn: bool,
    withdraw: bool,
    meter: &Meter,
) -> Result<(), Fail> {
    book_work(meter)?;
    let k = vote_book(w, c, &market::unit_id(w, c, q));
    let Some(book) = load::<VoteBook>(s, &k)? else { return Ok(()) };
    if withdraw {
        meter.add(2_000 * book.ballots.len() as u64)?;
        reduce(s, &book, &book.voter, now, None)?;
    }
    if burn {
        let mut u = unit(s, w, c, q, 3)?;
        if u.flags & VOTE_LOCK != 0 {
            ensure(u.lock_ref == book.hold_id, 0x341a, 3)?;
            hold(s, &book.hold_id, w, c, q)?;
            remove(s, &keys::unit_hold(&book.hold_id))?;
            u.flags &= !VOTE_LOCK;
            u.lock_ref = ZERO32;
            typed::put(s, &keys::unit(w, c, q), &u)?;
        }
        remove(s, &k)?;
    }
    Ok(())
}

pub fn unlock_vote(s: &mut dyn StateWrite, cx: &Cx, id: &B32) -> Result<bool, Fail> {
    let key = keys::unit_hold(id);
    let Some(raw) = s.get(&key).map_err(chain_state::records::AccessError::State)? else { return Ok(false) };
    if raw.get(4) != Some(&4) {
        return Ok(false);
    }
    let h = load::<UnitHold>(s, &key)?.ok_or(Fail::field(0x1002, 1))?;
    let (w, c, q) = (&h.work, h.class, h.serial);
    let p = cx.header.principal;
    ensure(heirs::acts_for(s, &cx.params.rules, &p, &h.owner)?, 0x1004, 1)?;
    if q == 0 {
        pooled::release(s, cx, id, &h)?;
    } else {
        let k = vote_book(w, c, &market::unit_id(w, c, q));
        let mut book = load::<VoteBook>(s, &k)?.ok_or(Fail::field(0x1002, 1))?;
        let mut u = unit(s, w, c, q, 1)?;
        ensure(book.hold_id == *id && u.flags & VOTE_LOCK != 0 && u.lock_ref == *id, 0x341a, 1)?;
        prune(s, &mut book, cx.block.time_ms)?;
        ensure(book.ballots.is_empty(), 0x3475, 1)?;
        remove(s, &k)?;
        remove(s, &key)?;
        u.flags &= !VOTE_LOCK;
        u.lock_ref = ZERO32;
        event(cx, &mut u.history_root, 51, &p, id, nft::class_quantity(c, 1), 0);
        typed::put(s, &keys::unit(w, c, q), &u)?;
    }
    Ok(true)
}
