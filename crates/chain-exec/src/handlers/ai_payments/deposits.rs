//! Wallet deposits, key changes and tickets. All quantities are in the current currency.
pub mod legacy;
use super::*;
use crate::typed::{Channel, ServingKeyOwner};
use chain_tx::{
    ai_channels as ac,
    ai_payments::{Key, Payment, Ticket},
    sig::Native,
};
const DEPOSIT: u16 = keys::family::DEPOSIT_ESCROW;
const CHANNEL_KEYS: u16 = keys::family::CHANNEL_PAY_KEYS;
const USED: u16 = keys::family::REDEEMED_TICKET;
const TOTAL: u16 = keys::family::WALLET_COMMITMENT;
pub(super) const EXPIRE: u16 = 0x0f53;
pub(super) const SETTLE: u16 = 0x0f3b;
const FAKE_PAYER_CAP: u128 = 50 * 10u128.pow(18);
const LEAVE: u128 = 10_000_000_000_000_000;
const WRONG_STATE: u16 = 0x3056;
const DEPOSIT_KEY_LIMIT: u64 = 90 * DAY;
const UNLOCK_DELAY: u64 = 7 * DAY;
const TICKET_LIFE: u64 = 7 * DAY;
const CLOSE_WINDOW: u64 = DAY;
const ZERO: B32 = [0; 32];
#[derive(Debug, Clone)]
struct Slot {
    key: Key,
    remove_at: u64,
    paid: Vec<u128>,
}
impl Slot {
    fn signs(&self, t: u64) -> bool {
        self.remove_at == 0 || t < self.remove_at
    }
}
#[derive(Debug)]
struct Deposit {
    owner: B32,
    asset: B32,
    status: u8,
    end: u64,
    reserve_at_fund: u128,
    scope: Vec<B32>,
    taken: Vec<u128>,
    slots: Vec<Slot>,
}
fn encode_slots(v: &mut Vec<u8>, slots: &[Slot], providers: usize) -> Result<(), ExecError> {
    if slots.len() > 8 {
        return Err(BROKEN);
    }
    v.push(slots.len() as u8);
    for slot in slots {
        if slot.paid.len() != providers {
            return Err(BROKEN);
        }
        v.push(slot.key.kind);
        v.extend(slot.key.key);
        v.extend(slot.key.expires.to_be_bytes());
        v.extend(slot.key.cap.to_be_bytes());
        v.extend(slot.remove_at.to_be_bytes());
        for amount in &slot.paid {
            v.extend(amount.to_be_bytes());
        }
    }
    Ok(())
}
fn slots(r: &mut Reader<'_>, providers: usize) -> Result<Vec<Slot>, u16> {
    let n = r.u8()?;
    if n > 8 {
        return Err(codes::MALFORMED);
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let key = Key { kind: r.u8()?, key: r.b32()?, expires: r.u64()?, cap: r.u128()? };
        let remove_at = r.u64()?;
        let paid = (0..providers).map(|_| r.u128()).collect::<Result<Vec<_>, _>>()?;
        out.push(Slot { key, remove_at, paid });
    }
    Ok(out)
}
fn deposit(s: &dyn StateView, asset: &B32, id: &B32) -> Result<Option<Deposit>, ExecError> {
    read(s, DEPOSIT, asset, id, |r| {
        let owner = r.b32()?;
        let asset = r.b32()?;
        let status = r.u8()?;
        let end = r.u64()?;
        let reserve_at_fund = r.u128()?;
        let n = r.u8()?;
        if !(1..=8).contains(&n) || !(1..=3).contains(&status) {
            return Err(codes::MALFORMED);
        }
        let mut scope = Vec::new();
        let mut taken = Vec::new();
        for _ in 0..n {
            scope.push(r.b32()?);
            taken.push(r.u128()?)
        }
        Ok(Deposit { owner, asset, status, end, reserve_at_fund, scope, taken, slots: slots(r, n.into())? })
    })
}
fn store(s: &mut dyn StateWrite, id: &B32, d: &Deposit) -> Result<(), ExecError> {
    if !(1..=8).contains(&d.scope.len()) || d.scope.len() != d.taken.len() {
        return Err(BROKEN);
    }
    let mut v = record(DEPOSIT);
    v.extend(d.owner);
    v.extend(d.asset);
    v.push(d.status);
    v.extend(d.end.to_be_bytes());
    v.extend(d.reserve_at_fund.to_be_bytes());
    v.push(d.scope.len() as u8);
    for (p, n) in d.scope.iter().zip(&d.taken) {
        v.extend(p);
        v.extend(n.to_be_bytes())
    }
    encode_slots(&mut v, &d.slots, d.scope.len())?;
    save(s, DEPOSIT, &d.asset, id, v)
}
fn erase(s: &mut dyn StateWrite, f: u16, asset: &B32, id: &B32) -> Result<(), ExecError> {
    s.delete(&key(f, asset, id)).map_err(AccessError::from)?;
    Ok(())
}
fn total(s: &dyn StateView, cur: &B32, p: &B32) -> Result<u128, ExecError> {
    if !ac::is_address_word(p) {
        return Err(BROKEN);
    }
    match read(s, TOTAL, cur, p, |r| r.u128())? {
        None => Ok(0),
        Some(n) if (1..=chain_tx::rules::SUPPLY_CAP).contains(&n) => Ok(n),
        _ => Err(BROKEN),
    }
}
fn put_total(s: &mut dyn StateWrite, p: &B32, cur: &B32, n: u128) -> Result<(), ExecError> {
    if !ac::is_address_word(p) || n > chain_tx::rules::SUPPLY_CAP {
        return Err(BROKEN);
    }
    if n == 0 {
        return erase(s, TOTAL, cur, p);
    }
    let mut v = record(TOTAL);
    v.extend(n.to_be_bytes());
    save(s, TOTAL, cur, p, v)
}
fn reduce(s: &mut dyn StateWrite, p: &B32, cur: &B32, n: u128) -> Result<(), ExecError> {
    let left = total(s, cur, p)?.checked_sub(n).ok_or(BROKEN)?;
    put_total(s, p, cur, left)
}
fn increase(s: &mut dyn StateWrite, p: &B32, cur: &B32, n: u128, field: u32) -> Result<(), Fail> {
    let next = total(s, cur, p)?
        .checked_add(n)
        .filter(|v| *cur != chain_tx::ids::asset_fake6529() || *v <= FAKE_PAYER_CAP)
        .ok_or(Fail::field(codes::PAYER_CAP, field))?;
    if money::balance(s, H::Address, p, cur)? < n + LEAVE {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, field));
    }
    put_total(s, p, cur, next)?;
    Ok(())
}
fn item_error(code: u16, field: u32, i: usize) -> Fail {
    Fail::Rule(codes::Reject::field(code, field, (i + 1) as u32))
}
fn authorize(s: &dyn StateView, owner: &B32, scope: &[B32], key: &Key) -> Result<bool, ExecError> {
    if key.kind == 1 {
        return Ok(key.key != *owner && !scope.contains(&key.key));
    }
    let k = keys::serving_key_owner(&key.key);
    Ok(!records::exists(s, &k)? || !scope.contains(&typed::get::<ServingKeyOwner, _>(s, &k)?.provider))
}
struct Change<'a> {
    owner: &'a B32,
    scope: &'a [B32],
    field: u32,
    now: u64,
    live: u64,
    channel: bool,
}
fn change(
    s: &dyn StateView,
    slots: &mut Vec<Slot>,
    info: Change<'_>,
    add: Vec<Key>,
    remove: &[u8],
) -> Result<(), Fail> {
    let Change { owner, scope, field, now, live, channel } = info;
    for (i, &idx) in remove.iter().enumerate() {
        if slots.get(usize::from(idx)).is_none_or(|slot| slot.remove_at != 0) {
            return Err(item_error(0x3017, 4, i));
        }
    }
    for (i, k) in add.iter().enumerate() {
        if slots
            .iter()
            .any(|x| x.key.kind == k.kind && x.key.key == k.key && x.signs(live) && (channel || x.key.expires > now))
        {
            return Err(item_error(0x3017, field, i));
        }
        if !authorize(s, owner, scope, k)? {
            return Err(item_error(codes::PAY_KEY_OF_PROVIDER, field, i));
        }
        if !channel && (k.expires <= now || k.expires > now.saturating_add(DEPOSIT_KEY_LIMIT)) {
            return Err(item_error(codes::BAD_EXPIRY, field, i));
        }
    }
    for &idx in remove {
        slots[usize::from(idx)].remove_at = live.checked_add(CLOSE_WINDOW).ok_or(BROKEN)?
    }
    for k in add {
        let new = Slot { key: k, remove_at: 0, paid: vec![0; if channel { 0 } else { scope.len() }] };
        if let Some(free) = slots.iter_mut().find(|x| !x.signs(live)) {
            *free = new
        } else {
            slots.push(new)
        }
    }
    if slots.len() > 8 || slots.iter().filter(|k| k.remove_at == 0).count() > 4 {
        return Err(Fail::field(0x3017, field));
    }
    Ok(())
}
fn owned(s: &dyn StateView, cx: &Cx<'_>, id: &B32, field: u32) -> Result<Deposit, Fail> {
    let d = deposit(s, &cx.params.currency_asset, id)?.ok_or(Fail::field(codes::NOT_FOUND, field))?;
    if d.owner != cx.header.key_id {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, field));
    }
    if d.asset != cx.params.currency_asset {
        return Err(Fail::field(WRONG_STATE, field));
    }
    Ok(d)
}
fn refund(s: &mut dyn StateWrite, id: &B32, d: &Deposit) -> Result<(), ExecError> {
    for h in [H::PayerDeposit, H::TicketReserve] {
        let n = money::balance(s, h, id, &d.asset)?;
        move_money(s, (h, id), (H::Address, &d.owner), &d.asset, n)?;
        reduce(s, &d.owner, &d.asset, n)?;
    }
    erase(s, DEPOSIT, &d.asset, id)
}
pub(super) fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, op: Payment) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let live = crate::halt_clock::live_at(s, cx)?;
    let owner = cx.header.key_id;
    let asset = cx.params.currency_asset;
    if wire::extended(&cx.params.rules) && matches!(&op, Payment::Keys(_, _, add, _) if !add.is_empty()) {
        legacy::funding(s, cx)?;
    }
    match op {
        Payment::Fund(mut id, funds, reserve, add, scope) => {
            legacy::funding(s, cx)?;
            let mut d = if id == ZERO {
                // A fresh deposit takes the kind of its escrow family.
                // Keep prior derivations for replay and never renumber an
                // existing deposit when the owner adds to it.
                let kind = if crate::handlers::ai_audit::registered(cx.params) || super::request::retiring(cx.params) {
                    DEPOSIT
                } else {
                    0x120b
                };
                id = chain_tx::ids::object_id(cx.tx_id, 0, kind);
                if deposit(s, &asset, &id)?.is_some()
                    || money::balance(s, H::PayerDeposit, &id, &asset)? != 0
                    || money::balance(s, H::TicketReserve, &id, &asset)? != 0
                {
                    return Err(BROKEN.into());
                }
                let mut slots = vec![];
                change(
                    s,
                    &mut slots,
                    Change { owner: &owner, scope: &scope, field: 5, now, live, channel: false },
                    add,
                    &[],
                )?;
                Deposit {
                    owner,
                    asset,
                    status: 1,
                    end: 0,
                    reserve_at_fund: 0,
                    taken: vec![0; scope.len()],
                    scope,
                    slots,
                }
            } else {
                owned(s, cx, &id, 1)?
            };
            if d.status != 1 {
                return Err(Fail::field(WRONG_STATE, 1));
            }
            increase(s, &owner, &asset, funds + reserve, 3)?;
            move_money(s, (H::Address, &owner), (H::PayerDeposit, &id), &asset, funds)?;
            move_money(s, (H::Address, &owner), (H::TicketReserve, &id), &asset, reserve)?;
            d.reserve_at_fund = money::balance(s, H::TicketReserve, &id, &asset)?;
            store(s, &id, &d)?;
        }
        Payment::Unlock(id) => {
            let mut d = owned(s, cx, &id, 1)?;
            if d.status != 1 {
                return Err(Fail::field(WRONG_STATE, 1));
            }
            d.status = 2;
            d.end = live.checked_add(UNLOCK_DELAY).ok_or(BROKEN)?;
            store(s, &id, &d)?;
        }
        Payment::Withdraw(id) => {
            let d = owned(s, cx, &id, 1)?;
            if d.status != 2 || live < d.end {
                return Err(Fail::field(WRONG_STATE, 1));
            }
            refund(s, &id, &d)?;
        }
        Payment::Keys(2, id, add, remove) => {
            let mut d = owned(s, cx, &id, 2)?;
            if !matches!(d.status, 1 | 2) {
                return Err(Fail::field(WRONG_STATE, 2));
            }
            change(
                s,
                &mut d.slots,
                Change { owner: &owner, scope: &d.scope, field: 3, now, live, channel: false },
                add,
                &remove,
            )?;
            store(s, &id, &d)?;
        }
        Payment::Redeem(items) => {
            if !records::exists(s, &keys::provider(&owner))? {
                return Err(Fail::field(codes::NOT_FOUND, 0));
            }
            let mut overspent = None;
            for (i, t) in items.iter().enumerate() {
                redeem(s, cx, live, t, i, &mut overspent)?
            }
        }
        _ => channel(live, s, cx, op)?,
    }
    Ok(())
}
fn redeem(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    live: u64,
    t: &Ticket,
    i: usize,
    overspent: &mut Option<B32>,
) -> Result<(), Fail> {
    let fail = |code| item_error(code, 1, i);
    let p = &cx.header.key_id;
    let now = cx.block.time_ms;
    let mut d = deposit(s, &cx.params.currency_asset, &t.id)?.ok_or_else(|| fail(codes::NOT_FOUND))?;
    // The joint schedule has no ticket issuance before its live clock.
    // Legacy preview obligations stay on that preview's original schedule.
    let cutoff = if wire::extended(&cx.params.rules) { live } else { now };
    if d.asset != cx.params.currency_asset || (d.status != 1 && cutoff >= d.end) {
        return Err(fail(WRONG_STATE));
    }
    let j = d.scope.iter().position(|q| q == p).ok_or_else(|| fail(codes::OUT_OF_SCOPE))?;
    let slot = d.slots.get_mut(usize::from(t.index)).ok_or_else(|| fail(codes::BAD_VOUCHER_SIG))?;
    if !slot.signs(live) {
        return Err(fail(0x3025));
    }
    if now >= slot.key.expires {
        return Err(fail(codes::EXPIRED_AT_EXECUTION));
    }
    if slot.paid[j].checked_add(t.face).is_none_or(|v| v > slot.key.cap) {
        return Err(fail(codes::LIMIT));
    }
    if t.expires <= now {
        return Err(fail(codes::TICKET_EXPIRED));
    }
    if t.expires > now.saturating_add(TICKET_LIFE) {
        return Err(fail(codes::BAD_EXPIRY));
    }
    let digest = t.digest(&cx.params.network_id);
    if !ac::voucher_key_verifies(&Native, slot.key.kind, &slot.key.key, &digest, &t.sig) {
        return Err(fail(codes::BAD_VOUCHER_SIG));
    }
    if !t.wins() {
        return Err(fail(codes::TICKET_LOSES));
    }
    if s.get(&key(USED, &d.asset, &digest)).map_err(AccessError::from)?.is_some() {
        return Err(fail(codes::TICKET_USED));
    }
    let funds = money::balance(s, H::PayerDeposit, &t.id, &d.asset)?.min(t.face);
    let mut reserve = 0;
    if funds < t.face {
        let room = (d.reserve_at_fund / d.scope.len() as u128).saturating_sub(d.taken[j]);
        reserve = room.min(t.face - funds).min(money::balance(s, H::TicketReserve, &t.id, &d.asset)?);
        if d.status != 3 {
            // Only one deposit may start settling in a batch. Leave other tickets unused.
            if overspent.is_some_and(|id| id != t.id) {
                return Ok(());
            }
            *overspent = Some(t.id);
            d.status = 3;
            d.end = cutoff.checked_add(DAY).ok_or(BROKEN)?;
            if wire::extended(&cx.params.rules) {
                let data = [&d.asset[..], &d.end.to_be_bytes()].concat();
                queue::add(
                    s,
                    queue::AI_DECIDING,
                    live,
                    Item { kind: SETTLE, due_time: d.end, object_ref: t.id, data },
                )?;
            } else {
                schedule(s, SETTLE, now, d.end, &t.id, &d.asset)?;
            }
        }
    }
    let paid = funds + reserve;
    if paid < t.minimum {
        return Err(fail(codes::INSUFFICIENT_BALANCE));
    }
    d.taken[j] = d.taken[j].checked_add(reserve).ok_or(BROKEN)?;
    slot.paid[j] = slot.paid[j].checked_add(paid).ok_or(BROKEN)?;
    move_money(s, (H::PayerDeposit, &t.id), (H::Address, p), &d.asset, funds)?;
    move_money(s, (H::TicketReserve, &t.id), (H::Address, p), &d.asset, reserve)?;
    reduce(s, &d.owner, &d.asset, paid)?;
    store(s, &t.id, &d)?;
    let mut v = record(USED);
    v.extend(t.expires.to_be_bytes());
    v.extend(paid.to_be_bytes());
    save(s, USED, &d.asset, &digest, v)?;
    if wire::extended(&cx.params.rules) {
        // Capture the conversion at insertion. A later halt can delay
        // collection but cannot allow re-use of an expired ticket.
        let due_time = live.checked_add(t.expires - now).ok_or(BROKEN)?;
        let data = [&USED.to_be_bytes()[..], &t.expires.to_be_bytes(), &d.asset].concat();
        queue::add(s, crate::halt_clock::RECLAIM, live, Item { kind: EXPIRE, due_time, object_ref: digest, data })?;
    } else {
        let due = t.expires.checked_add(DAY).ok_or(BROKEN)?;
        schedule(s, EXPIRE, now, due, &digest, &d.asset)?;
    }
    Ok(())
}
pub(super) fn expire_use(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if it.data.len() != 42 || it.data[..2] != USED.to_be_bytes() {
        return Err(BROKEN);
    }
    let expires = u64::from_be_bytes(it.data[2..10].try_into().map_err(|_| BROKEN)?);
    if expires < it.due_time || expires > env.block.time_ms {
        return Err(BROKEN);
    }
    let asset = &env.params.currency_asset;
    if it.data[10..] != asset[..] {
        return Ok(());
    }
    let id = &it.object_ref;
    if read(s, USED, asset, id, |r| Ok((r.u64()?, r.u128()?)))?.is_some_and(|(end, _)| end == expires) {
        erase(s, USED, asset, id)?;
    }
    Ok(())
}
pub(super) fn due(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let id = &it.object_ref;
    match it.kind {
        SETTLE => {
            if let Some(d) = deposit(s, &env.params.currency_asset, id)? {
                if d.status == 3 && d.end == it.due_time && d.asset == env.params.currency_asset {
                    refund(s, id, &d)?
                }
            }
        }
        EXPIRE => {
            if read(s, USED, &env.params.currency_asset, id, |r| Ok((r.u64()?, r.u128()?)))?
                .is_some_and(|(t, _)| t.checked_add(DAY) == Some(it.due_time))
            {
                erase(s, USED, &env.params.currency_asset, id)?
            }
        }
        _ => return Err(BROKEN),
    }
    Ok(())
}
// A channel opened before this draft already has a voucher key. Keep
// that key in slot zero. Track only money placed under the draft's cap.
struct Extra {
    tracked: u128,
    closing: bool,
    out: bool,
    slots: Vec<Slot>,
}
fn extra(s: &dyn StateView, id: &B32, ch: &Channel) -> Result<Extra, ExecError> {
    let x = read(s, CHANNEL_KEYS, &ch.asset_id, id, |r| {
        let tracked = r.u128()?;
        let closing = r.u8()?;
        let out = r.u8()?;
        if closing > 1 || out > 1 || out > closing {
            return Err(codes::MALFORMED);
        }
        Ok(Extra { tracked, closing: closing == 1, out: out == 1, slots: slots(r, 0)? })
    })?
    .unwrap_or_else(|| Extra {
        tracked: 0,
        closing: false,
        out: false,
        slots: vec![Slot {
            key: Key { kind: ch.key_type, key: ch.key, expires: 0, cap: 0 },
            remove_at: 0,
            paid: vec![],
        }],
    });
    if ch.deposited.checked_sub(ch.paid).is_none_or(|n| n < x.tracked) {
        return Err(BROKEN);
    }
    Ok(x)
}
fn save_extra(s: &mut dyn StateWrite, asset: &B32, id: &B32, x: &Extra) -> Result<(), ExecError> {
    let mut v = record(CHANNEL_KEYS);
    v.extend(x.tracked.to_be_bytes());
    v.push(x.closing.into());
    v.push(x.out.into());
    encode_slots(&mut v, &x.slots, 0)?;
    save(s, CHANNEL_KEYS, asset, id, v)
}
pub(crate) fn verifies(
    live: u64,
    s: &dyn StateView,
    cx: &Cx<'_>,
    id: &B32,
    ch: &Channel,
    digest: &B32,
    sig: &[u8],
) -> Result<bool, Fail> {
    let x = extra(s, id, ch)?;
    for (i, k) in x.slots.iter().enumerate() {
        if !k.signs(live) {
            continue;
        }
        if i != 0 {
            cx.meter.add(chain_tx::work::ai_channels::sig_ru(sig).ok_or(BROKEN)?)?;
        }
        if ac::voucher_key_verifies(&Native, k.key.kind, &k.key.key, digest, sig) {
            return Ok(true);
        }
    }
    Ok(false)
}
fn decrease(s: &mut dyn StateWrite, provider: &B32, asset: &B32, n: u128) -> Result<(), ExecError> {
    if n != 0 {
        let mut b = bond(s, provider, asset)?;
        b.exposure = b.exposure.checked_sub(n).ok_or(BROKEN)?;
        put_bond(s, provider, asset, &b)?;
    }
    Ok(())
}
pub(crate) fn account(s: &mut dyn StateWrite, id: &B32, ch: &Channel, paid: u128, done: bool) -> Result<(), ExecError> {
    let mut x = extra(s, id, ch)?;
    let amount = if done { x.tracked } else { paid.min(x.tracked) };
    if !x.out {
        decrease(s, &ch.provider, &ch.asset_id, amount)?
    }
    if amount > 0 {
        reduce(s, &ch.payer, &ch.asset_id, amount)?
    }
    if done {
        erase(s, CHANNEL_KEYS, &ch.asset_id, id)?
    } else if amount > 0 {
        x.tracked -= amount;
        save_extra(s, &ch.asset_id, id, &x)?
    }
    Ok(())
}
fn track(s: &mut dyn StateWrite, ch: &Channel, x: &mut Extra, amount: u128) -> Result<(), Fail> {
    let mut b = bond(s, &ch.provider, &ch.asset_id)?;
    let p = typed::get::<Provider, _>(s, &keys::provider(&ch.provider))?;
    if b.status >= 2 || p.status != 1 {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    if b.bond < b.bond_required {
        return Err(Fail::field(0x3011, 1));
    }
    if amount == 0 {
        return Ok(());
    }
    increase(s, &ch.payer, &ch.asset_id, amount, 2)?;
    x.tracked = x.tracked.checked_add(amount).ok_or(BROKEN)?;
    b.exposure = b.exposure.checked_add(amount).ok_or(BROKEN)?;
    put_bond(s, &ch.provider, &ch.asset_id, &b)?;
    Ok(())
}
pub(crate) fn opened(s: &mut dyn StateWrite, id: &B32, ch: &Channel) -> Result<(), Fail> {
    let mut x = extra(s, id, ch)?;
    track(s, ch, &mut x, ch.deposited)?;
    save_extra(s, &ch.asset_id, id, &x)?;
    Ok(())
}
fn channel(live: u64, s: &mut dyn StateWrite, cx: &Cx<'_>, op: Payment) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let who = cx.header.key_id;
    let (id, field) = match &op {
        Payment::Keys(1, id, ..) => (*id, 2),
        Payment::Topup(id, ..) | Payment::Close(id) => (*id, 1),
        _ => return Err(BROKEN.into()),
    };
    let ck = keys::channel(&id);
    if !records::exists(s, &ck)? {
        return Err(Fail::field(codes::NOT_FOUND, field));
    }
    let mut ch = typed::get::<Channel, _>(s, &ck)?;
    if ch.asset_id != cx.params.currency_asset {
        return Err(Fail::field(codes::CHANNEL_STATE, field));
    }
    if live >= ch.settle_at && matches!(op, Payment::Close(_)) {
        account(s, &id, &ch, 0, true)?;
        super::super::ai_channels::end(s, &id, &ch)?;
        return Ok(());
    }
    if who != ch.payer && !(matches!(op, Payment::Close(_)) && who == ch.provider) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, field));
    }
    let mut x = extra(s, &id, &ch)?;
    if live >= ch.settle_at {
        return Err(Fail::field(codes::CHANNEL_STATE, field));
    }
    let prior = ch.settle_at;
    match op {
        Payment::Topup(_, amount, expiry) => {
            legacy::funding(s, cx)?;
            if x.closing {
                return Err(Fail::field(codes::CHANNEL_STATE, 1));
            }
            let moves = expiry != ch.expires_at;
            if moves
                && (expiry < ch.expires_at || expiry < now || expiry > now.saturating_add(cx.params.ch_max_lifetime))
            {
                return Err(Fail::field(codes::BAD_EXPIRY, 3));
            }
            if !moves && amount == 0 {
                return Err(Fail::field(codes::NO_CHANGE, 0));
            }
            ch.deposited = ch
                .deposited
                .checked_add(amount)
                .filter(|q| *q <= cx.params.ch_max_deposit)
                .ok_or(Fail::field(0x3015, 2))?;
            track(s, &ch, &mut x, amount)?;
            move_money(s, (H::Address, &who), (H::Channel, &id), &ch.asset_id, amount)?;
            if moves {
                ch.expires_at = expiry;
                ch.settle_at = prior.max((expiry - (now - live)).checked_add(cx.params.ch_grace).ok_or(BROKEN)?)
            }
        }
        Payment::Close(_) => {
            if x.closing {
                return Err(Fail::field(codes::CHANNEL_STATE, 1));
            }
            let end = live.checked_add(CLOSE_WINDOW).ok_or(BROKEN)?;
            if end >= prior {
                return Err(Fail::field(codes::NO_CHANGE, 1));
            }
            ch.settle_at = end;
            x.closing = true;
            // Outstanding vouchers remain covered through the entire close window.
        }
        Payment::Keys(_, _, add, remove) => {
            change(
                s,
                &mut x.slots,
                Change { owner: &who, scope: &[ch.provider], field: 3, now, live, channel: true },
                add,
                &remove,
            )?;
        }
        _ => return Err(BROKEN.into()),
    }
    if ch.settle_at != prior {
        queue::add(s, crate::halt_clock::lane(cx), live, super::super::ai_channels::settle_item(&id, ch.settle_at))?;
    }
    save_extra(s, &ch.asset_id, &id, &x)?;
    typed::put(s, &ck, &ch)?;
    Ok(())
}
