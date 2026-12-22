//! Private direct-wallet standing payments and store proofs.
//! Terms and proof paths follow catalogue ST.3 to ST.7. Settlement uses
//! the bound wallet that took a seat. Refunds return to the funding wallet.

use super::Cx;
use crate::{
    error::{ExecError, Fail},
    held_money, money,
    params::Env,
    signer::Signer,
};
use chain_state::{
    keys::HolderKind,
    queue::{self, Item},
    records::AccessError,
    state::{Overlay, StateView, StateWrite},
};
use chain_tx::{
    codes::Reject,
    hash::{address_word, keccak256, Abi, B32, ZERO32},
    ids::object_id,
    schema::Value,
    standing::{self as op, Version},
};

// ST.1 assigns permanent, network-wide numbers in two distinct namespaces.
const NUMBER_STANDING: u8 = 14;
const NUMBER_STORE: u8 = 15;
mod facts;
mod pricing;
pub use pricing::price_bound;
pub(crate) use pricing::price_used;
mod seeds;
mod watch;
pub use seeds::seed_apply;
use seeds::{resume, seed};
mod storage;
pub use storage::follow;
use storage::*;
#[cfg(test)]
mod tests;
pub const CLOSE: u16 = 0x0f48;
pub const PURGE: u16 = 0x0f49;
const DAY: u64 = 86_400_000;
const LIMIT: u32 = u32::MAX - 39;
const CORRUPT: ExecError = ExecError::Invariant("invalid standing record");
type Wallet = [u8; 20];
type Exec<T> = Result<T, ExecError>;
type ResultOf<T> = Result<T, Fail>;
fn fail(c: u16) -> Fail {
    Reject::new(c).into()
}
fn field(c: u16, f: u32) -> Fail {
    Fail::field(c, f)
}
fn key(f: u8, id: &B32, suffix: &[u8]) -> Vec<u8> {
    [&[0x0b, 0x10 + f][..], id, suffix].concat()
}
fn read(s: &dyn StateView, k: &[u8]) -> Exec<Option<Vec<u8>>> {
    let Some(data) = s.get(k).map_err(AccessError::from)? else { return Ok(None) };
    if data.get(..4) != Some(&[0x0b, k[1], 0, 1]) {
        return Err(CORRUPT);
    }
    Ok(Some(data[4..].to_vec()))
}
fn put(s: &mut dyn StateWrite, k: &[u8], val: &[u8]) -> Exec<()> {
    let data = [&[0x0b, k[1], 0, 1][..], val].concat();
    s.set(k, data).map_err(AccessError::from)?;
    Ok(())
}
fn drop_key(s: &mut dyn StateWrite, k: &[u8]) -> Exec<()> {
    s.delete(k).map_err(AccessError::from)?;
    Ok(())
}
struct Cursor<'a>(&'a [u8]);
impl Cursor<'_> {
    fn next<const N: usize>(&mut self) -> Exec<[u8; N]> {
        let (a, b) = self.0.split_at_checked(N).ok_or(CORRUPT)?;
        self.0 = b;
        a.try_into().map_err(|_| CORRUPT)
    }
    fn byte(&mut self) -> Exec<u8> {
        Ok(self.next::<1>()?[0])
    }
    fn u16(&mut self) -> Exec<u16> {
        Ok(u16::from_be_bytes(self.next()?))
    }
    fn u32(&mut self) -> Exec<u32> {
        Ok(u32::from_be_bytes(self.next()?))
    }
    fn u64(&mut self) -> Exec<u64> {
        Ok(u64::from_be_bytes(self.next()?))
    }
    fn u128(&mut self) -> Exec<u128> {
        Ok(u128::from_be_bytes(self.next()?))
    }
    fn end(self) -> Exec<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CORRUPT)
        }
    }
}
#[derive(Default, Clone, Copy)]
struct Slot {
    day: u32,
    base: u16,
    paid: u16,
}
struct Pay {
    funder: B32,
    wallet: Wallet,
    asset: B32,
    rate: u128,
    seats: u16,
    mode: u8,
    flags: u8,
    start: u32,
    through: u32,
    stop: u32,
    spare: u128,
    store: B32,
    mask: u64,
    count: u16,
    note: B32,
    created: u64,
    ended: bool,
    ring: [Slot; 8],
    nodes: Vec<facts::Node>,
    watchers: Vec<B32>,
}
impl Pay {
    fn load(s: &dyn StateView, id: &B32) -> Exec<Option<Self>> {
        let Some(data) = read(s, &key(0, id, &[]))? else { return Ok(None) };
        let mut r = Cursor(&data);
        let funder = r.next()?;
        let asset = r.next()?;
        let rate = r.u128()?;
        let seats = r.u16()?;
        let mode = r.byte()?;
        let flags = r.byte()?;
        let status = r.byte()?;
        let mut p = Self {
            funder,
            asset,
            rate,
            seats,
            mode,
            flags,
            mask: r.u64()?,
            count: r.u16()?,
            start: r.u32()?,
            through: r.u32()?,
            stop: r.u32()?,
            spare: r.u128()?,
            store: r.next()?,
            note: r.next()?,
            created: r.u64()?,
            ended: status == 3,
            ring: [Slot::default(); 8],
            nodes: vec![],
            watchers: vec![],
            wallet: [0; 20],
        };
        let n = r.u32()?;
        if !(1..=16).contains(&n)
            || !(1..=64).contains(&seats)
            || !(1..=4).contains(&mode)
            || !(1..=3).contains(&status)
            || (status != 3 && (status == 2) != (p.stop != 0))
            || rate == 0
            || rate > 21_000_000_000_000_000_000_000_000_000
            || p.through > LIMIT
            || p.stop > p.through
            || p.count > 4096
        {
            return Err(CORRUPT);
        }
        for index in 0..n {
            let kind = r.byte()?;
            let count = r.u32()?;
            if count > index {
                return Err(CORRUPT);
            }
            let mut mask = 0u16;
            for _ in 0..count {
                let i = u32::from(r.byte()?);
                if i >= index || mask & (1 << i) != 0 {
                    return Err(CORRUPT);
                }
                mask |= 1 << i;
            }
            let len = r.u32()? as usize;
            if len > 74 {
                return Err(CORRUPT);
            }
            let (arg, tail) = r.0.split_at_checked(len).ok_or(CORRUPT)?;
            r.0 = tail;
            p.nodes.push((kind, mask, arg.to_vec()));
        }
        let watcher_count = r.u32()?;
        if watcher_count > 16 {
            return Err(CORRUPT);
        }
        for _ in 0..watcher_count {
            p.watchers.push(r.next()?);
        }
        let slots = r.u32()?;
        if slots != if mode == 1 { 0 } else { 8 } {
            return Err(CORRUPT);
        }
        for slot in p.ring.iter_mut().take(slots as usize) {
            *slot = Slot { day: r.u32()?, base: r.u16()?, paid: r.u16()? };
        }
        p.wallet = r.next()?;
        r.end()?;
        Ok(Some(p))
    }
    fn save(&self, s: &mut dyn StateWrite, id: &B32) -> Exec<()> {
        let status = if self.ended {
            3
        } else if self.stop != 0 {
            2
        } else {
            1
        };
        let mut d = [
            &self.funder[..],
            &self.asset,
            &self.rate.to_be_bytes(),
            &self.seats.to_be_bytes(),
            &[self.mode, self.flags, status],
            &self.mask.to_be_bytes(),
            &self.count.to_be_bytes(),
            &self.start.to_be_bytes(),
            &self.through.to_be_bytes(),
            &self.stop.to_be_bytes(),
            &self.spare.to_be_bytes(),
            &self.store,
            &self.note,
            &self.created.to_be_bytes(),
        ]
        .concat();
        d.extend((self.nodes.len() as u32).to_be_bytes());
        for (kind, mask, arg) in &self.nodes {
            d.push(*kind);
            d.extend(mask.count_ones().to_be_bytes());
            for i in 0..16u8 {
                if *mask & (1 << i) != 0 {
                    d.push(i);
                }
            }
            d.extend((arg.len() as u32).to_be_bytes());
            d.extend(arg);
        }
        d.extend((self.watchers.len() as u32).to_be_bytes());
        for w in &self.watchers {
            d.extend(w);
        }
        let slots = if self.mode == 1 { 0u32 } else { 8 };
        d.extend(slots.to_be_bytes());
        for slot in self.ring.iter().take(slots as usize) {
            d.extend(slot.day.to_be_bytes());
            d.extend(slot.base.to_be_bytes());
            d.extend(slot.paid.to_be_bytes());
        }
        d.extend(self.wallet);
        put(s, &key(0, id, &[]), &d)
    }
    fn end(&self) -> u32 {
        if self.stop == 0 {
            self.through
        } else {
            self.stop
        }
    }
    fn due(&self) -> u64 {
        (self.end() as u64 + 31) * DAY
    }
    fn cost(&self) -> u128 {
        self.rate * self.seats as u128
    }
    fn left(&self) -> u16 {
        self.mask.count_ones() as u16 + self.count
    }
    fn touch(&mut self, today: u32) {
        let slot = &mut self.ring[today as usize % 8];
        if slot.day != today {
            *slot = Slot { day: today, base: self.count, paid: 0 }
        }
    }
    fn base(&self, d: u32, today: u32) -> u16 {
        (d..=today)
            .take(8)
            .find_map(|x| {
                let slot = self.ring[x as usize % 8];
                (slot.day == x).then_some(slot.base)
            })
            .unwrap_or(self.count)
    }
}
struct Fields<'a>(&'a [Value]);
impl<'a> Fields<'a> {
    fn id(&self, i: usize) -> Exec<B32> {
        self.0[i].as_b32().ok_or(CORRUPT)
    }
    fn n(&self, i: usize) -> Exec<u128> {
        self.0[i].as_uint().ok_or(CORRUPT)
    }
    fn bytes(&self, i: usize) -> Exec<&'a [u8]> {
        self.0[i].as_bytes().ok_or(CORRUPT)
    }
    fn list(&self, i: usize) -> Exec<&'a [Value]> {
        self.0[i].as_list().ok_or(CORRUPT)
    }
}
fn condition(items: &[Value]) -> Exec<Vec<facts::Node>> {
    items
        .iter()
        .map(|item| {
            let f = Fields(item.as_struct().ok_or(CORRUPT)?);
            let mut mask = 0;
            for i in f.list(1)? {
                mask |= 1u16 << i.as_uint().ok_or(CORRUPT)?;
            }
            let arg = f.bytes(2)?.to_vec();
            Ok((f.n(0)? as u8, mask, arg))
        })
        .collect()
}
fn push(s: &mut dyn StateWrite, now: u64, id: B32, due: u64, n: u16) -> Exec<()> {
    let (kind, data) = if n == 0 { (CLOSE, vec![]) } else { (PURGE, vec![n.min(16) as u8]) };
    queue::add(s, queue::EXPIRY, now, Item { kind, due_time: due, object_ref: id, data })?;
    Ok(())
}
struct Actor {
    who: B32,
    wallet: Wallet,
    today: u32,
    now: u64,
    height: u64,
    asset: B32,
}
impl Actor {
    fn fund(&self, s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, amount: u128, field_no: u32) -> ResultOf<()> {
        if money::balance(s, HolderKind::Address, &address_word(&self.wallet), &self.asset)? < amount {
            return Err(field(0x1007, field_no));
        }
        held_money::hold(s, &cx.params.rules, &self.wallet, id, &self.asset, amount)?;
        Ok(())
    }
}
fn funded(start: u32, amount: u128, cost: u128, f: u32) -> ResultOf<u32> {
    let through = start as u128 + amount / cost;
    if through > LIMIT as u128 {
        return Err(field(0x2b10, f));
    }
    Ok(through as u32)
}
fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &Actor, f: &Fields<'_>) -> ResultOf<()> {
    let id = object_id(cx.tx_id, 0, 0x0b10);
    if Pay::load(s, &id)?.is_some() {
        return Err(fail(0x2b14));
    }
    let cost = f.n(1)? * f.n(2)?;
    let amount = f.n(4)?;
    let through = funded(a.today, amount, cost, 5)?;
    let store = attach_store(s, a, f)?;
    let mut watchers = vec![];
    for (i, w) in f.list(9)?.iter().enumerate() {
        let w = w.as_b32().ok_or(CORRUPT)?;
        if crate::typed::get::<crate::typed::Principal, _>(s, &chain_state::keys::principal(&w))?.kind != 1 {
            return Err(Reject::field(0x100f, 10, i as u32).into());
        }
        watchers.push(w);
    }
    let pay = Pay {
        funder: a.who,
        wallet: a.wallet,
        asset: a.asset,
        rate: f.n(1)?,
        seats: f.n(2)? as u16,
        mode: f.n(3)? as u8,
        flags: f.n(7)? as u8,
        start: a.today + 1,
        through,
        stop: 0,
        spare: amount % cost,
        store,
        mask: 0,
        count: 0,
        note: f.id(10)?,
        created: a.now,
        ended: false,
        ring: [Slot::default(); 8],
        nodes: condition(f.list(8)?)?,
        watchers,
    };
    a.fund(s, cx, &id, amount, 5)?;
    pay.save(s, &id)?;
    crate::numbers::assign(s, NUMBER_STANDING, &ZERO32, &id, a.height)?;
    push(s, a.now, id, pay.due(), 0)?;
    Ok(())
}
fn update(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &Actor, code: u16, f: &Fields<'_>) -> ResultOf<()> {
    let id = f.id(0)?;
    let mut p = Pay::load(s, &id)?.ok_or(field(0x1002, 1))?;
    if p.asset != a.asset {
        return Err(fail(0x2b2a));
    }
    if p.funder != a.who || p.wallet != a.wallet {
        return Err(fail(0x1004));
    }
    if p.ended || p.stop != 0 || p.through < a.today {
        return Err(fail(0x2b14));
    }
    if code == op::TOPUP {
        let amount = f.n(1)?;
        let total = p.spare + amount;
        p.through = funded(p.through, total, p.cost(), 2)?;
        p.spare = total % p.cost();
        a.fund(s, cx, &id, amount, 2)?;
    } else {
        let largest = largest_store(s, &p.store)?;
        let notice = (1 + (largest >> 36)).min(7) as u32;
        p.stop = p.through.min((a.today + notice).max(p.start + 6));
        let refund = (p.through - p.stop) as u128 * p.cost() + p.spare;
        p.spare = 0;
        held_money::pay_out(s, &id, &p.asset, &p.wallet, refund, a.height)?;
        push(s, a.now, id, p.due(), 0)?;
    }
    p.save(s, &id)?;
    Ok(())
}

struct Member {
    who: B32,
    wallet: Wallet,
    index: u16,
    from: u32,
    paid: u32,
    checked: u32,
    failed: u32,
    bits: u16,
    merges: u8,
}
impl Member {
    fn load(s: &dyn StateView, id: &B32, who: &B32, seat: bool) -> Exec<Option<Self>> {
        let Some(b) = read(s, &key(if seat { 2 } else { 9 }, id, who))? else { return Ok(None) };
        let mut r = Cursor(&b);
        let index = r.u16()?.checked_sub(1).ok_or(CORRUPT)?;
        let forward = read(s, &key(if seat { 1 } else { 8 }, id, &index.to_be_bytes()))?.ok_or(CORRUPT)?;
        let mut other = Cursor(&forward);
        if other.next::<32>()? != *who {
            return Err(CORRUPT);
        }
        if seat {
            r.end()?;
            if index >= 64 {
                return Err(CORRUPT);
            }
            r = other;
        } else {
            other.end()?;
        }
        let m = Self {
            who: *who,
            index,
            from: r.u32()?,
            paid: r.u32()?,
            checked: if seat { r.u32()? } else { 0 },
            failed: r.u32()?,
            bits: r.u16()?,
            merges: r.byte()?,
            wallet: if seat { r.next()? } else { [0; 20] },
        };
        r.end()?;
        Ok(Some(m))
    }
    fn save(&self, s: &mut dyn StateWrite, id: &B32, seat: bool) -> Exec<()> {
        let mut back = (self.index + 1).to_be_bytes().to_vec();
        let mut fwd = self.who.to_vec();
        let v = if seat { &mut fwd } else { &mut back };
        v.extend(self.from.to_be_bytes());
        v.extend(self.paid.to_be_bytes());
        if seat {
            v.extend(self.checked.to_be_bytes());
        }
        v.extend(self.failed.to_be_bytes());
        v.extend(self.bits.to_be_bytes());
        v.push(self.merges);
        if seat {
            v.extend(self.wallet);
        }
        put(s, &key(if seat { 2 } else { 9 }, id, &self.who), &back)?;
        put(s, &key(if seat { 1 } else { 8 }, id, &self.index.to_be_bytes()), &fwd)
    }
    fn delete(&self, s: &mut dyn StateWrite, id: &B32, p: &mut Pay, seat: bool) -> Exec<()> {
        if seat {
            p.mask &= !(1u64 << self.index);
            drop_key(s, &key(1, id, &self.index.to_be_bytes()))?;
            drop_key(s, &key(2, id, &self.who))?;
        } else {
            p.count = p.count.checked_sub(1).ok_or(CORRUPT)?;
            if self.index != p.count {
                let moved = occupant(s, id, p.count, false)?.ok_or(CORRUPT)?;
                let mut entry = Self::load(s, id, &moved, false)?.ok_or(CORRUPT)?;
                entry.index = self.index;
                entry.save(s, id, false)?;
            }
            drop_key(s, &key(8, id, &p.count.to_be_bytes()))?;
            drop_key(s, &key(9, id, &self.who))?;
        }
        if seat || p.mode != 1 {
            release(s, &p.store, &self.who)?
        }
        Ok(())
    }

    /// Never pay a day that preceded the necessary wallet binding.
    fn true_read(&mut self, s: &dyn StateView, cx: &Cx<'_>, p: &Pay, t: u32, cover: Option<u32>) -> Exec<()> {
        let today = cx.block.cycle_day().ok_or(CORRUPT)?;
        let mut top = today.saturating_sub(1).min(cover.unwrap_or(u32::MAX));
        if p.has_tdh() {
            top = top.min(t)
        }
        let from = self.checked.saturating_add(1);
        let h = p.first_held(s, cx, self, from, top)?;
        if h > from {
            if self.paid < self.checked {
                return Ok(());
            }
            self.checked = h - 1;
            self.paid = h - 1;
        }
        if cover.is_some() && h <= top {
            self.checked = self.checked.max(top)
        }
        self.merges = facts::merges(s, &self.who)?;
        Ok(())
    }
    fn settle(&mut self, s: &mut dyn StateWrite, id: &B32, p: &Pay, a: &Actor, through: u32) -> Exec<()> {
        if p.ended || p.asset != a.asset {
            return Ok(());
        }
        let cap = p.end().min(a.today.saturating_sub(1));
        if !p.dynamic() {
            self.checked = self.checked.max(cap)
        }
        let last = cap.min(self.checked).min(through);
        let due = p.rate * last.saturating_sub(self.paid) as u128;
        self.paid = self.paid.max(last);
        held_money::pay_out(s, id, &p.asset, &self.wallet, due, a.height)
    }
}
fn occupant(s: &dyn StateView, id: &B32, index: u16, seat: bool) -> Exec<Option<B32>> {
    read(s, &key(if seat { 1 } else { 8 }, id, &index.to_be_bytes()))?
        .map(|b| {
            if b.len() != if seat { 71 } else { 32 } {
                return Err(CORRUPT);
            }
            b[..32].try_into().map_err(|_| CORRUPT)
        })
        .transpose()
}
fn participant(s: &mut dyn StateWrite, id: &B32, p: &mut Pay, mut m: Member) -> ResultOf<()> {
    if p.count >= 4096 {
        return Err(fail(0x2b13));
    }
    m.index = p.count;
    p.count += 1;
    m.save(s, id, false)?;
    Ok(())
}
fn lottery(draw: B32, id: &B32, who: &B32) -> B32 {
    Abi::tagged("6529.StandingLottery.v1").bytes32(&draw).bytes32(id).bytes32(who).hash()
}
fn active(s: &dyn StateView, who: &B32) -> Exec<bool> {
    let person = crate::typed::get::<crate::typed::Principal, _>(s, &chain_state::keys::principal(who))?;
    Ok(person.kind == 1 && person.status == 1 && person.merged_into == ZERO32)
}
fn join(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &Actor, f: &Fields<'_>) -> ResultOf<()> {
    let id = f.id(0)?;
    let mut pay = Pay::load(s, &id)?.ok_or(field(0x1002, 1))?;
    let p = &mut pay;
    let act = f.n(1)?;
    let seat = f.n(2)? as u16;
    let subject = f.id(3)?;
    if p.asset != a.asset {
        return Err(fail(0x2b2a));
    }
    if p.ended || !matches!((p.mode, act), (1, 1..=4) | (2..=4, 4 | 5)) {
        return Err(fail(0x2b14));
    }
    if act == 4 {
        if (p.mode == 1) != (subject == ZERO32) {
            return Err(field(0x2b10, 4));
        }
        let who = if p.mode == 1 {
            occupant(s, &id, seat, true)?.ok_or(field(0x1002, 3))?
        } else {
            p.touch(a.today);
            subject
        };
        let mut m = Member::load(s, &id, &who, p.mode == 1)?.ok_or(field(0x1002, 4))?;
        let (live, through) = status(s, &p.store, &who, a.today)?;
        let ended = !live || !active(s, &who)?;
        let t = if ended { 0 } else { p.settled(s, &who, false)?.ok_or(fail(0x2b29))? };
        let ok = !ended && p.qualifies(s, cx, &m, live)?;
        let end = ended || !ok && m.failed != 0 && m.failed.checked_add(1) == Some(t);
        if ok {
            m.failed = 0
        } else {
            m.failed = t
        }
        if p.mode == 1 {
            m.settle(s, &id, p, a, through)?
        }
        if !end && ok && who == a.who && m.merges != facts::merges(s, &who)? {
            if p.mode == 1 {
                m.true_read(s, cx, p, t, None)?
            } else {
                m.merges = facts::merges(s, &who)?;
                m.from = m.from.max(a.today)
            }
        }
        if end {
            m.delete(s, &id, p, p.mode == 1)?
        } else {
            m.save(s, &id, p.mode == 1)?
        }
        p.save(s, &id)?;
        return Ok(());
    }
    let from = a.today.checked_add(if p.mode == 3 { 2 } else { 1 }).ok_or(fail(0x2b14))?;
    if p.stop != 0 || from > p.through {
        return Err(fail(0x2b14));
    }
    let window = a.today <= p.start;
    if match act {
        1 => !window && a.today < p.start + 4,
        2 => !window,
        3 => !(p.start + 2..=p.start + 3).contains(&a.today),
        _ => false,
    } {
        return Err(fail(0x2b14));
    }
    if matches!(act, 1 | 3) && seat >= p.seats {
        return Err(field(0x2b10, 3));
    }
    if act == 2 && p.mask.count_ones() < p.seats as u32 {
        return Err(fail(0x2b2b));
    }
    let app = Member::load(s, &id, &a.who, false)?;
    if Member::load(s, &id, &a.who, true)?.is_some() || app.is_some() && matches!(act, 2 | 5) {
        return Err(fail(0x2b16));
    }
    if act == 3 && app.is_none() {
        return Err(fail(0x2b22));
    }
    let watches = p.nodes.iter().any(|n| n.0 == 39 && n.2.get(46) == Some(&0) && n.2.first() != Some(&1));
    p.settled(s, &a.who, watches)?.ok_or(fail(0x2b29))?;
    let bits = p.join_bits(s, cx, &id, &a.who, f.bytes(7)?)?;
    let joined = Member {
        who: a.who,
        wallet: a.wallet,
        index: seat,
        from,
        paid: from - 1,
        checked: from - 1,
        failed: 0,
        bits,
        merges: facts::merges(s, &a.who)?,
    };
    if matches!(act, 1 | 3) {
        if let Some(m) = app {
            m.delete(s, &id, p, false)?
        }
        if let Some(other) = occupant(s, &id, seat, true)? {
            let mut old = Member::load(s, &id, &other, true)?.ok_or(CORRUPT)?;
            let (live, through) = status(s, &p.store, &other, a.today)?;
            let valid = live && active(s, &other)?;
            if valid
                && (act != 3
                    || lottery(seed(s, p.start + 2)?, &id, &other) <= lottery(seed(s, p.start + 2)?, &id, &a.who))
            {
                return Err(field(0x2b15, 3));
            }
            old.settle(s, &id, p, a, through)?;
            old.delete(s, &id, p, true)?;
            if valid {
                participant(s, &id, p, old)?
            }
        }
    }
    if act != 2 {
        reserve(s, p, a, f)?
    }
    if !p.qualifies(s, cx, &joined, true)? {
        return Err(fail(0x2b17));
    }
    if matches!(act, 1 | 3) {
        p.mask |= 1 << seat;
        joined.save(s, &id, true)?
    } else {
        if p.mode != 1 {
            p.touch(a.today)
        }
        participant(s, &id, p, joined)?
    }
    p.save(s, &id)?;
    Ok(())
}
fn daily_pay(s: &dyn StateView, p: &mut Pay, m: &mut Member, id: &B32, d: u32, today: u32) -> Exec<u128> {
    let base = p.base(d, today).max(1);
    let won = if p.mode == 3 {
        let hash = Abi::tagged("6529.StandingDraw.v1").bytes32(&seed(s, d)?).bytes32(id).bytes32(&m.who).hash();
        modulo(hash, u64::from(p.base(d - 1, today).max(1))) < u64::from(p.seats)
    } else {
        true
    };
    let share = if p.mode == 4 { p.cost() / u128::from(base) } else { p.rate };
    let slot = &mut p.ring[d as usize % 8];
    if slot.day != d {
        *slot = Slot { day: d, base, paid: 0 }
    }
    m.paid = d;
    if !won || slot.paid >= if p.mode == 4 { base } else { p.seats } {
        return Ok(0);
    }
    slot.paid += 1;
    Ok(share)
}
fn claim(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Actor,
    id: &B32,
    d: u32,
    merge_update: &mut bool,
    entries: &[op::Entry<'_>],
) -> Exec<()> {
    let Some(mut p) = Pay::load(s, id)? else { return Ok(()) };
    let seat = p.mode == 1;
    if p.ended || p.asset != a.asset || seat != (d == 0) {
        return Ok(());
    }
    let Some(mut m) = Member::load(s, id, &a.who, seat)? else { return Ok(()) };
    if !seat {
        if d < m.from || d <= m.paid || d > p.end() || d > a.today {
            return Ok(());
        }
        if !matches!((p.mode, a.today - d), (2, 0) | (3, 0..=6) | (4, 1..=7)) {
            return Ok(());
        }
        p.touch(a.today);
    }
    let (live, through) = status(s, &p.store, &a.who, a.today)?;
    let watches = entries.iter().any(|entry| {
        p.nodes.get(entry.1 as usize).is_some_and(|n| n.0 == 39 && n.2.get(46) == Some(&1) && n.2.first() != Some(&1))
    });
    let t = p.settled(s, &a.who, watches)?;
    let ok = t.is_some() && p.qualifies(s, cx, &m, true)?;
    let end = !live || !ok && t.is_some() && m.failed != 0 && m.failed.checked_add(1) == t;
    if let Some(day) = t {
        m.failed = if ok { 0 } else { day }
    }
    let old_bits = m.bits;
    let check =
        watch::Check { s, cx, pay: &p, id, who: a.who, first: if seat { m.checked.saturating_add(1) } else { d } };
    let (bits, cover) = if ok { check.claim_bits(old_bits, entries)? } else { (old_bits, 0) };
    m.bits = bits;
    let pay = ok && (bits == old_bits || p.qualifies(s, cx, &m, true)?);
    if seat {
        m.wallet = a.wallet;
        m.settle(s, id, &p, a, through)?;
        if pay && p.dynamic() {
            m.true_read(s, cx, &p, t.ok_or(CORRUPT)?, Some(cover))?;
            m.settle(s, id, &p, a, through)?;
        }
    } else if live && pay && (!p.has_tdh() || d <= t.ok_or(CORRUPT)?) {
        if p.first_held(s, cx, &m, d, d)? == d {
            let amount = daily_pay(s, &mut p, &mut m, id, d, a.today)?;
            held_money::pay_out(s, id, &p.asset, &a.wallet, amount, a.height)?;
        } else {
            m.paid = d
        }
        *merge_update |= m.merges != facts::merges(s, &m.who)?;
    }
    m.bits = old_bits;
    if end {
        m.delete(s, id, &mut p, seat)?
    } else {
        m.save(s, id, seat)?
    }
    p.save(s, id)
}
fn leave(s: &mut dyn StateWrite, a: &Actor, id: &B32) -> Exec<bool> {
    let Some(mut p) = Pay::load(s, id)? else { return Ok(false) };
    let seat = Member::load(s, id, &a.who, true)?;
    let applicant = Member::load(s, id, &a.who, false)?;
    let held = seat.is_some();
    let Some(mut m) = seat.or(applicant) else { return Ok(false) };
    if held {
        let through = proven_through(s, &p.store, &a.who)?;
        m.settle(s, id, &p, a, through)?;
    } else if p.mode != 1 {
        p.touch(a.today)
    }
    m.delete(s, id, &mut p, held)?;
    p.save(s, id)?;
    Ok(true)
}
fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, f: &Fields<'_>, a: &Actor) -> ResultOf<()> {
    match code {
        op::OPEN => open(s, cx, a, f),
        op::TOPUP | op::STOP => update(s, cx, a, code, f),
        op::JOIN => join(s, cx, a, f),
        op::CREATE | op::MOVE => edit(s, cx, a, code, f),
        op::PROVE => {
            for proof in op::proofs(f.bytes(0)?, false)? {
                prove(s, a, &proof)?
            }
            Ok(())
        }
        op::CLAIM => {
            let mut update = false;
            let evidence = op::entries(f.bytes(1)?, f.list(0)?.len(), 2)?;
            let mut rest = evidence.as_slice();
            let mut entries = f.list(0)?.iter().peekable();
            let mut index = 0;
            while let Some(item) = entries.next() {
                let v = Fields(item.as_struct().ok_or(CORRUPT)?);
                let id = v.id(0)?;
                let (for_item, later) = rest.split_at(rest.partition_point(|x| x.0 == index));
                claim(s, cx, a, &id, v.n(1)? as u32, &mut update, for_item)?;
                index += 1;
                rest = later;
                if update && entries.peek().and_then(|next| next.as_struct()?.first()?.as_b32()) != Some(id) {
                    if let Some(mut m) = Member::load(s, &id, &a.who, false)? {
                        m.merges = facts::merges(s, &a.who)?;
                        m.from = m.from.max(a.today);
                        m.save(s, &id, false)?;
                    }
                    update = false;
                }
            }
            Ok(())
        }
        op::LEAVE => {
            let mut any = false;
            for item in f.list(0)? {
                any |= leave(s, a, &item.as_b32().ok_or(CORRUPT)?)?
            }
            if !any {
                return Err(fail(0x2b22));
            }
            Ok(())
        }
        _ => Err(fail(0x0106)),
    }
}
/// Rehearse all items together so a later item sees the earlier changes.
/// Only the net credit to this authenticated wallet can cover the fee.
pub(crate) fn claimed_total<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    a: &chain_tx::envelope::Admitted,
    signer: &Signer,
) -> ResultOf<Option<u128>> {
    let chain_tx::ops::Op::Devnet(body) = &a.op else { return Ok(None) };
    if body.row().code != op::CLAIM {
        return Ok(None);
    }
    let h = &a.tx.header;
    let mut draft = Overlay::new(view);
    let balance =
        |s: &dyn StateView| money::balance(s, HolderKind::Address, &h.key_id, &env.params.rules.currency_asset);
    let before = balance(&draft)?;
    let cx = Cx {
        header: h,
        tx_id: &a.tx_id,
        signer,
        block: &env.block,
        params: env.params,
        tdh: env.tdh,
        rosters: &crate::consensus::NoRosters,
        meter: &crate::meter::UNMETERED,
        fee: None,
        entry_ordinal: env.entry_ordinal,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    run(&mut draft, &cx, op::CLAIM, body.value())?;
    Ok(Some(balance(&draft)?.checked_sub(before).ok_or(CORRUPT)?))
}
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> ResultOf<()> {
    op::check(code, body, cx.header, &cx.params.rules)?;
    let Signer::Wallet { address } = cx.signer else { return Err(field(0x0205, 2)) };
    let who = cx.header.principal;
    if address_word(address) != cx.header.key_id || money::bound_to(s, address)? != Some(who) || !active(s, &who)? {
        return Err(field(0x0205, 2));
    }
    let a = Actor {
        who,
        wallet: *address,
        asset: cx.params.rules.currency_asset,
        today: cx.block.cycle_day().ok_or(CORRUPT)?,
        now: cx.block.time_ms,
        height: cx.block.height,
    };
    let mut overlay = Overlay::new(&*s);
    apply(&mut overlay, cx, code, &Fields(body.as_struct().ok_or(CORRUPT)?), &a)?;
    if let (op::CLAIM, Some(fee)) = (code, cx.fee) {
        let reserve = fee.claim_reservation();
        if reserve > 0 {
            let balance = |view: &dyn StateView| money::balance(view, HolderKind::Address, &cx.header.key_id, &a.asset);
            if balance(&overlay)?.checked_sub(balance(s)?).ok_or(CORRUPT)? < reserve {
                return Err(CORRUPT.into());
            }
            money::debit(&mut overlay, HolderKind::Address, &cx.header.key_id, &a.asset, reserve)?;
            fee.held_back(reserve);
        }
    }
    for (k, v) in overlay.into_diff() {
        if let Some(d) = v { s.set(&k, d) } else { s.delete(&k) }.map_err(AccessError::from)?
    }
    Ok(())
}
pub fn item_cost(it: &Item) -> u64 {
    match (it.kind, it.data.as_slice()) {
        (CLOSE, []) => 5000,
        (PURGE, [n @ 1..=16]) => 5000 + 3000 * u64::from(*n),
        _ => 53000,
    }
}
pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Exec<()> {
    let id = &it.object_ref;
    let now = env.block.time_ms;
    if it.due_time > now || !matches!((it.kind, it.data.as_slice()), (CLOSE, []) | (PURGE, [1..=16])) {
        return Err(CORRUPT);
    }
    let Some(mut p) = Pay::load(s, id)? else { return Ok(()) };
    if it.kind == CLOSE {
        if p.ended {
            return Ok(());
        }
        let today = env.block.cycle_day().ok_or(CORRUPT)?;
        let after_stall = (u64::from(resume(s, today)?) + 2) * DAY;
        if it.due_time < p.due() || now < after_stall {
            return push(s, now, *id, p.due().max(after_stall), 0);
        }
        if p.asset == env.params.rules.currency_asset {
            let left = held_money::held(s, id, &p.asset)?;
            held_money::pay_out(s, id, &p.asset, &p.wallet, left, env.block.height)?;
        } else {
            held_money::drop_retired(s, id, &p.asset, &env.params.rules.currency_asset)?;
        }
        p.ended = true;
        detach(s, &p.store)?;
    } else {
        if !p.ended || it.due_time < p.due() {
            return Err(CORRUPT);
        }
        for _ in 0..it.data[0] {
            if p.left() == 0 {
                break;
            }
            let seat = p.mask != 0;
            let idx = if seat { p.mask.trailing_zeros() as u16 } else { p.count - 1 };
            let who = occupant(s, id, idx, seat)?.ok_or(CORRUPT)?;
            let member = Member::load(s, id, &who, seat)?.ok_or(CORRUPT)?;
            member.delete(s, id, &mut p, seat)?;
        }
    }
    if p.left() == 0 {
        return drop_key(s, &key(0, id, &[]));
    }
    p.save(s, id)?;
    push(s, now, *id, it.due_time, p.left())
}
