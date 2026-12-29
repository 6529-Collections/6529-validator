//! A provider's wallet alone adds a bond, requests a withdrawal or exits.
//! The queue pays the wallet after the delay, with no audit still open.
use super::Cx;
use crate::{
    error::{ExecError, Fail},
    money,
    params::Env,
    signer::Signer,
    typed::{self, Provider, ServingKey},
};
use chain_state::{
    keys::{self, HolderKind as H},
    queue::{self, Item},
    records::{self, AccessError},
    state::{Overlay, StateView, StateWrite},
};
use chain_tx::{
    ai_payments as wire, codes,
    hash::{address_word, B32},
    schema::{Reader, Value},
};
pub(crate) mod deposits;
pub use deposits::legacy;
const DAY: u64 = 86_400_000;
const EXIT_DELAY: u64 = 15 * DAY;
const HOUR: u64 = 3_600_000;
const RELEASE: u16 = 0x0f3a;
const BOND: u16 = keys::family::PROVIDER_BOND;
const BROKEN: ExecError = ExecError::Invariant("a payment record outside its bounds");
fn key(f: u16, asset: &B32, id: &B32) -> Vec<u8> {
    [&f.to_be_bytes()[..], asset, id].concat()
}
fn record(f: u16) -> Vec<u8> {
    [&f.to_be_bytes()[..], &1u16.to_be_bytes()].concat()
}
fn payload(f: u16) -> Option<u32> {
    match f {
        keys::family::PROVIDER_BOND => Some(2150),
        keys::family::CHANNEL_PAY_KEYS => Some(539),
        keys::family::DEPOSIT_ESCROW => Some(2019),
        _ => None,
    }
}
fn read<F, T>(v: &dyn StateView, f: u16, asset: &B32, id: &B32, parse: F) -> Result<Option<T>, ExecError>
where
    F: FnOnce(&mut Reader<'_>) -> Result<T, u16>,
{
    let Some(bytes) = v.get(&key(f, asset, id)).map_err(AccessError::from)? else { return Ok(None) };
    let mut r = Reader::new(&bytes);
    if r.u16() != Ok(f) || r.u16() != Ok(1) {
        return Err(BROKEN);
    }
    if let Some(m) = payload(f) {
        if r.len_prefix(m).map_err(|_| BROKEN)? != bytes.len().checked_sub(8).ok_or(BROKEN)? {
            return Err(BROKEN);
        }
    }
    let x = parse(&mut r).map_err(|_| BROKEN)?;
    r.finish().map_err(|_| BROKEN)?;
    Ok(Some(x))
}
fn save(s: &mut dyn StateWrite, f: u16, asset: &B32, id: &B32, bytes: Vec<u8>) -> Result<(), ExecError> {
    let bytes = if let Some(m) = payload(f) {
        let n = bytes.len().checked_sub(4).filter(|&n| n <= m as usize).ok_or(BROKEN)?;
        [&bytes[..4], &(n as u32).to_be_bytes(), &bytes[4..]].concat()
    } else {
        bytes
    };
    let k = key(f, asset, id);
    crate::switch::preview::track(s, &k).map_err(AccessError::from)?;
    s.set(&k, bytes).map_err(AccessError::from)?;
    Ok(())
}
/// Status zero uses the existing provider record. Three means suspended,
/// four exiting and five exited. The bond balance uses the provider address.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Bond {
    pub status: u8,
    pub bond: u128,
    pub bond_required: u128,
    pub exposure: u128,
    pub suspended_until: u64,
    pub exit_at: u64,
    pub last_retired: u64,
    pub open_audits: u32,
    pub pending_withdraw: u128,
    pub withdraw_at: u64,
    pub commitments: Vec<B32>,
}
pub fn bond(v: &dyn StateView, id: &B32, asset: &B32) -> Result<Bond, ExecError> {
    Ok(read(v, BOND, asset, id, |r| {
        let mut b = Bond {
            status: r.u8()?,
            bond: r.u128()?,
            bond_required: r.u128()?,
            exposure: r.u128()?,
            suspended_until: r.u64()?,
            exit_at: r.u64()?,
            last_retired: r.u64()?,
            open_audits: r.u32()?,
            pending_withdraw: r.u128()?,
            withdraw_at: r.u64()?,
            commitments: Vec::new(),
        };
        let n = r.u8()?;
        if n > 64 || b.status > 5 {
            return Err(codes::MALFORMED);
        }
        for _ in 0..n {
            b.commitments.push(r.b32()?)
        }
        Ok(b)
    })?
    .unwrap_or_default())
}
pub fn put_bond(s: &mut dyn StateWrite, id: &B32, asset: &B32, b: &Bond) -> Result<(), ExecError> {
    if b.commitments.len() > 64 || b.status > 5 {
        return Err(BROKEN);
    }
    let mut v = record(BOND);
    v.push(b.status);
    for n in [b.bond, b.bond_required, b.exposure] {
        v.extend(n.to_be_bytes())
    }
    for n in [b.suspended_until, b.exit_at, b.last_retired] {
        v.extend(n.to_be_bytes())
    }
    v.extend(b.open_audits.to_be_bytes());
    v.extend(b.pending_withdraw.to_be_bytes());
    v.extend(b.withdraw_at.to_be_bytes());
    v.push(b.commitments.len() as u8);
    for c in &b.commitments {
        v.extend(c)
    }
    save(s, BOND, asset, id, v)
}
fn schedule(
    s: &mut dyn StateWrite,
    kind: u16,
    now: u64,
    due_time: u64,
    id: &B32,
    asset: &B32,
) -> Result<(), ExecError> {
    queue::add(s, queue::EXPIRY, now, Item { kind, due_time, object_ref: *id, data: asset.to_vec() })?;
    Ok(())
}
fn move_money(s: &mut dyn StateWrite, from: (H, &B32), to: (H, &B32), asset: &B32, n: u128) -> Result<(), ExecError> {
    if n != 0 {
        money::debit(s, from.0, from.1, asset, n)?;
        money::credit(s, to.0, to.1, asset, n)?;
    }
    Ok(())
}
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let parsed = wire::parse(code, body, cx.header, &cx.params.rules)?;
    if !matches!(cx.signer,Signer::PreIdentity{address} if address_word(address)==cx.header.key_id) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    let mut ov = Overlay::new(&*s);
    let f = body.as_struct().ok_or(BROKEN)?;
    match code {
        0x1006..=0x1008 => provider(&mut ov, cx, code, f)?,
        _ => deposits::execute(&mut ov, cx, parsed)?,
    }
    for (k, v) in ov.into_diff() {
        match v {
            Some(v) => s.set(&k, v),
            None => s.delete(&k),
        }
        .map_err(AccessError::from)?
    }
    Ok(())
}
fn provider(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, f: &[Value]) -> Result<(), Fail> {
    let id = &cx.header.key_id;
    let k = keys::provider(id);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 0));
    }
    let mut p = typed::get::<Provider, _>(&*s, &k)?;
    let mut b = bond(s, id, &cx.params.currency_asset)?;
    let now = cx.block.time_ms;
    let asset = &cx.params.currency_asset;
    let status = if b.status == 0 { p.status } else { b.status };
    let amount = f.first().and_then(Value::as_uint).unwrap_or_default();
    if b.bond != money::balance(&*s, H::Bond, id, asset)? {
        return Err(BROKEN.into());
    }
    match code {
        0x1006 => {
            if !matches!(status, 1..=3) {
                return Err(Fail::field(0x3013, 0));
            }
            if money::balance(&*s, H::Address, id, asset)? < amount {
                return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 1));
            }
            b.bond = b.bond.checked_add(amount).ok_or(BROKEN)?;
            move_money(s, (H::Address, id), (H::Bond, id), asset, amount)?;
            if status == 3 && now >= b.suspended_until && b.bond >= b.bond_required {
                b.status = 0;
                b.suspended_until = 0;
                p.status = 1;
                typed::put(s, &k, &p)?;
            }
        }
        0x1007 => {
            if !matches!(status, 1..=3) {
                return Err(Fail::field(codes::STATUS, 0));
            }
            if !b.commitments.is_empty() {
                super::ai_audit::retire_at_exit(s, id, &b.commitments, now, cx.params)?;
                b.last_retired = now;
                b.commitments.clear();
            }
            let end = now.checked_add(HOUR - now % HOUR).ok_or(BROKEN)?;
            for i in p.keys.drain(..) {
                let sk = keys::serving_key(id, i);
                let mut key = typed::get_present::<ServingKey, _>(&*s, &sk, "missing serving key")?;
                key.retired_at = end;
                typed::put(s, &sk, &key)?;
            }
            p.status = 2;
            typed::put(s, &k, &p)?;
            b.status = 4;
            b.pending_withdraw = 0;
            b.withdraw_at = 0;
            b.exit_at = now.checked_add(EXIT_DELAY).ok_or(BROKEN)?;
            if b.last_retired != 0 {
                b.exit_at = b.exit_at.max(b.last_retired.checked_add(30 * DAY).ok_or(BROKEN)?)
            }
            schedule(s, RELEASE, now, b.exit_at, id, asset)?;
        }
        _ => {
            if !matches!(status, 1 | 2) {
                return Err(Fail::field(codes::STATUS, 0));
            }
            if b.pending_withdraw != 0 {
                return Err(Fail::field(0x3052, 0));
            }
            b.pending_withdraw = amount;
            b.withdraw_at = now.checked_add(EXIT_DELAY).ok_or(BROKEN)?;
            schedule(s, RELEASE, now, b.withdraw_at, id, asset)?;
        }
    }
    put_bond(s, id, asset, &b)?;
    Ok(())
}
pub(crate) const DECIDE_DEPOSIT: u16 = deposits::SETTLE;
pub(crate) fn settle_deposit(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if it.data.len() != 40 || it.data[32..] != it.due_time.to_be_bytes() {
        return Err(BROKEN);
    }
    if it.data[..32] != env.params.currency_asset[..] {
        return Ok(());
    }
    deposits::due(s, it, env)
}
pub(crate) const TICKET_EXPIRY: u16 = deposits::EXPIRE;
pub(crate) fn expire_ticket(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    deposits::expire_use(s, it, env)
}
pub fn item_cost(_: &Item) -> u64 {
    80_000
}
pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let now = env.block.time_ms;
    if !wire::accounting(&env.params.rules)
        || now < it.due_time
        || !matches!(it.kind, RELEASE | deposits::SETTLE | deposits::EXPIRE)
    {
        return Err(BROKEN);
    }
    // The first rehearsal used empty data while only the test asset existed.
    // A stale release can name the same provider and due time after the switch.
    let queued_asset: B32 = if it.data.is_empty() {
        chain_tx::ids::asset_fake6529()
    } else {
        it.data.as_slice().try_into().map_err(|_| BROKEN)?
    };
    if queued_asset != env.params.currency_asset {
        return Ok(());
    }
    if it.kind != RELEASE {
        return deposits::due(s, it, env);
    }
    let id = &it.object_ref;
    let asset = &env.params.currency_asset;
    let mut b = bond(s, id, asset)?;
    let exiting = b.status == 4;
    let due = if exiting { b.exit_at } else { b.withdraw_at };
    if due == 0 || it.due_time != due {
        return Ok(());
    }
    if b.open_audits > 0 || (!exiting && (b.status == 3 || b.suspended_until > now)) {
        let next = now.checked_add(DAY).ok_or(BROKEN)?;
        if exiting {
            b.exit_at = next
        } else {
            b.withdraw_at = next
        }
        schedule(s, RELEASE, now, next, id, asset)?;
    } else {
        if b.bond != money::balance(s, H::Bond, id, asset)? {
            return Err(BROKEN);
        }
        let n = if exiting {
            b.status = 5;
            b.exit_at = 0;
            b.bond
        } else {
            b.pending_withdraw.min(b.bond.saturating_sub(b.bond_required))
        };
        b.pending_withdraw = 0;
        b.withdraw_at = 0;
        b.bond -= n;
        move_money(s, (H::Bond, id), (H::Address, id), asset, n)?;
    }
    put_bond(s, id, asset, &b)
}
#[cfg(test)]
mod tests;

pub(crate) mod request;
