//! A pooled ballot locks the maximum concurrent vote, plus any quantity
//! carried in from another holder. It never adds together overlapping votes.
use super::*;

// 1743 counts the principal's holds. 174A is the separate display grant
// book keyed by wallet. Never write a lock count into the display book.
#[derive(Default)]
struct Counters {
    held: u64,
    holds: u16,
    grants: Vec<Grant>,
}
impl Wire for Counters {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        let held = r.u64()?;
        let holds = r.u16()?;
        let n = r.u32()?;
        if n > 16 || holds > 16 || held < u64::from(holds) || (held == 0) != (holds == 0) {
            return Err(1);
        }
        let grants = (0..n).map(|_| Grant::read(r)).collect::<Result<_, _>>()?;
        Ok(Self { held, holds, grants })
    }
    fn emit(&self, b: &mut Vec<u8>) {
        self.held.emit(b);
        self.holds.emit(b);
        (self.grants.len() as u32).emit(b);
        for g in &self.grants {
            g.encode(b);
        }
    }
}

pub(super) fn anchor(s: &dyn StateView, p: &B32) -> Result<B32, Fail> {
    let a = typed::get::<Principal, _>(s, &keys::principal(p))?.anchor;
    ensure(money::bound_to(s, &a)? == Some(*p), 0x3405, 3)?;
    Ok(address_word(&a))
}
pub(super) fn silent(s: &dyn StateView, a: &Work, w: &B32, c: u8, owner: &B32, now: u64) -> Result<u64, Fail> {
    if a.court == ZERO32 {
        Ok(0)
    } else {
        court::stop_dormant(s, w, c, 0, owner, now)
    }
}

pub fn pooled_vote_lock(s: &dyn StateView, w: &B32, c: u8, owner: &B32) -> Result<B32, Fail> {
    Ok(load::<VoteBook>(s, &vote_book(w, c, owner))?.map_or(ZERO32, |b| b.hold_id))
}
pub fn pooled_vote_quantity(s: &dyn StateView, w: &B32, c: u8, owner: &B32) -> Result<u64, Fail> {
    Ok(load::<VoteBook>(s, &vote_book(w, c, owner))?.map_or(0, |b| b.quantity))
}

struct Position {
    owner: B32,
    before: u64,
    holding: Holding,
    book: VoteBook,
    lock: UnitHold,
}

impl Position {
    fn read(s: &dyn StateView, w: &B32, c: u8, owner: &B32) -> Result<Self, Fail> {
        let address = word_address(owner).ok_or(Fail::field(0x3405, 3))?;
        let p = money::bound_to(s, &address)?.ok_or(Fail::field(0x3405, 3))?;
        ensure(anchor(s, &p)? == *owner, 0x3405, 3)?;
        let holding = typed::get::<Holding, _>(s, &keys::holding(w, c, owner))?;
        let book = load::<VoteBook>(s, &vote_book(w, c, owner))?.unwrap_or_default();
        let lock = if book.hold_id == ZERO32 {
            UnitHold { kind: 4, owner: p, work: *w, class: c, reference: *w, ..Default::default() }
        } else {
            hold(s, &book.hold_id, w, c, 0)?
        };
        if lock.owner != p
            || lock.quantity != book.quantity
            || book.quantity > holding.locked
            || book.carried > book.quantity
            || book.voter != ZERO32
        {
            return Err(ExecError::Invariant("inconsistent pooled vote book").into());
        }
        Ok(Self { owner: *owner, before: book.quantity, holding, book, lock })
    }

    fn begin(&mut self, id: B32, now: u64) {
        if self.book.quantity == 0 {
            self.book.hold_id = id;
            self.lock.made = now;
            self.lock.until = 0;
        }
    }

    fn release_due(&mut self, now: u64) -> u64 {
        if self.book.carried == 0 || now < self.book.until_ms {
            return 0;
        }
        let released = self.book.carried;
        self.book.quantity -= released;
        self.book.carried = 0;
        self.book.until_ms = self.lock.until;
        released
    }

    fn commit(mut self, s: &mut dyn StateWrite) -> Result<(), Fail> {
        let h = &mut self.lock;
        h.quantity = self.book.quantity;
        let key = KeyBuilder::new(0x1743).b32(&h.work).u8(h.class).b32(&h.owner).build();
        let mut count = load::<Counters>(s, &key)?.unwrap_or_default();
        if self.before == 0 && h.quantity != 0 {
            ensure(count.holds < 16, 0x3474, 3)?;
            count.holds += 1;
        } else if self.before != 0 && h.quantity == 0 {
            count.holds = count.holds.checked_sub(1).ok_or_else(overflow)?;
        }
        count.held = add(sub(count.held, self.before)?, h.quantity)?;
        self.holding.locked = add(sub(self.holding.locked, self.before)?, h.quantity)?;
        if count.holds == 0 && count.grants.is_empty() {
            remove(s, &key)?
        } else {
            save(s, &key, &count)?
        }
        let key = vote_book(&h.work, h.class, &self.owner);
        let k = keys::unit_hold(&self.book.hold_id);
        if h.quantity == 0 {
            remove(s, &key)?;
            remove(s, &k)?;
        } else {
            if self.book.carried == 0 {
                self.book.until_ms = h.until;
            }
            save(s, &key, &self.book)?;
            save(s, &k, h)?;
        }
        typed::put(s, &keys::holding(&h.work, h.class, &self.owner), &self.holding)?;
        Ok(())
    }

    // An entirely released incoming lock ends, even if the next effect
    // of the transaction immediately places a new one.
    fn settle(&mut self, s: &mut dyn StateWrite, now: u64) -> Result<(), Fail> {
        if self.release_due(now) != 0 && self.book.quantity == 0 {
            remove(s, &keys::unit_hold(&self.book.hold_id))?;
            self.book = VoteBook::default();
        }
        Ok(())
    }
}

pub(super) fn cast(s: &mut dyn StateWrite, cx: &Cx, a: &Work, b: &Ballot, id: &B32, total: u64) -> Result<(), Fail> {
    let (now, w, c) = (cx.block.time_ms, &b.work_id, b.class_index);
    let owner = anchor(s, &cx.header.principal)?;
    let mut p = Position::read(s, w, c, &owner)?;
    p.settle(s, now)?;
    if p.book.ballots.len() == MAX_BALLOTS {
        cx.meter.add(1_000 * p.book.ballots.len() as u64)?;
        prune(s, &mut p.book, now)?;
    }
    if !p.book.ballots.contains(id) {
        ensure(p.book.ballots.len() < MAX_BALLOTS, 0x3809, 3)?;
        p.book.ballots.push(*id);
    }
    let free = sub(sub(p.holding.quantity, p.holding.locked)?, p.holding.granted)?;
    let ceiling = add(sub(p.before, p.book.carried)?, free)?;
    ensure(total <= ceiling, 0x3405, 3)?;
    if a.court != ZERO32 {
        cx.meter.add(court::dormant_work(s, w)?)?;
    }
    ensure(total <= ceiling.saturating_sub(silent(s, a, w, c, &owner, now)?), 0x3807, 3)?;
    p.begin(ids::object_id(cx.tx_id, 0, 0x1740), now);
    p.book.quantity = p.book.quantity.max(add(total, p.book.carried)?);
    p.lock.until = p.lock.until.max(b.end_ms);
    p.commit(s)
}

pub(super) fn release(s: &mut dyn StateWrite, cx: &Cx, id: &B32, h: &UnitHold) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let mut p = Position::read(s, &h.work, h.class, &anchor(s, &h.owner)?)?;
    ensure(p.book.hold_id == *id, 0x341a, 1)?;
    let released = p.release_due(now);
    prune(s, &mut p.book, now)?;
    if p.book.ballots.is_empty() && p.book.carried == 0 {
        p.book.quantity = 0;
    } else {
        ensure(released > 0, 0x3475, 1)?;
    }
    let q = sub(p.before, p.book.quantity)?;
    p.commit(s)?;
    note(s, cx, &h.work, 51, &cx.header.principal, id, nft::class_quantity(h.class, q), 0)
}

#[allow(clippy::too_many_arguments)]
pub fn pooled_strip(
    s: &mut dyn StateWrite,
    w: &B32,
    c: u8,
    owner: &B32,
    to: Option<&B32>,
    q: u64,
    now: u64,
    tx_id: &B32,
    position: u32,
) -> Result<(), Fail> {
    strip(s, w, c, owner, to, q, now, tx_id, position, None)
}

pub(in crate::handlers::beyond::roles) fn burn_pooled(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    owner: &B32,
    q: u64,
) -> Result<(), Fail> {
    book_work(cx.meter)?;
    strip(s, w, c, owner, None, q, cx.block.time_ms, cx.tx_id, 0, Some(cx.meter))
}

#[allow(clippy::too_many_arguments)]
fn strip(
    s: &mut dyn StateWrite,
    w: &B32,
    c: u8,
    owner: &B32,
    to: Option<&B32>,
    q: u64,
    now: u64,
    tx_id: &B32,
    position: u32,
    meter: Option<&Meter>,
) -> Result<(), Fail> {
    let mut p = Position::read(s, w, c, owner)?;
    let short = q.saturating_sub(p.release_due(now));
    let end = p.lock.until.max(p.book.until_ms);
    ensure(short <= p.book.quantity, 0x3405, 3)?;
    p.book.quantity -= short;
    p.book.carried = p.book.carried.min(p.book.quantity);
    if short > 0 {
        if let Some(meter) = meter {
            meter.add(2_000 * p.book.ballots.len() as u64)?;
        }
        reduce(s, &p.book, &p.lock.owner, now, Some(p.book.quantity - p.book.carried))?;
    }
    if p.before != 0 {
        p.commit(s)?;
    }
    if let Some(dst) = to.filter(|_| short != 0) {
        ensure(dst != owner, 0x3405, 3)?;
        let mut r = Position::read(s, w, c, dst)?;
        r.settle(s, now)?;
        r.begin(ids::object_id(tx_id, position, 0x1740), now);
        r.book.until_ms = if r.book.carried == 0 { end } else { end.max(r.book.until_ms) };
        r.book.carried = add(r.book.carried, short)?;
        r.book.quantity = add(r.book.quantity, short)?;
        r.lock.until = r.lock.until.max(end);
        r.commit(s)?;
    }
    Ok(())
}
