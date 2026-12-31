//! NF5.9. A class keeps its list position even if its maker withdrew the
//! draft or the class never received any funds. Only its original currency
//! balance belongs to this walk. No other asset or class terms change.
use super::{header, read, registered, AccessError, ExecError, Fail, StateView, StateWrite};
use crate::{held_money, switch, typed, Params};
use chain_state::{keys, records};
use chain_tx::{actions, ids, rules::Rules};

const CURSOR: u16 = 0x1c05;
const BAD: ExecError = ExecError::Invariant("invalid NFT pot retirement");

fn count(s: &dyn StateView) -> Result<u64, ExecError> {
    registered::count(s).map_err(|err| match err {
        Fail::Stop(err) => err,
        Fail::Rule(_) => BAD,
    })
}

fn save(s: &mut dyn StateWrite, next: u64, end: u64) -> Result<(), ExecError> {
    let mut b = header(CURSOR);
    b.extend(next.to_be_bytes());
    b.extend(end.to_be_bytes());
    s.set(&CURSOR.to_be_bytes(), b).map_err(AccessError::State)?;
    Ok(())
}

pub(crate) fn begin_retirement(s: &mut dyn StateWrite, prev: &Rules, next: &Rules) -> Result<u64, ExecError> {
    if !actions::active(prev) {
        return Ok(0);
    }
    if prev.network_id != next.network_id || !switch::changes_currency(prev, next)? {
        return Err(BAD);
    }
    let end = count(s)?;
    if end != 0 {
        save(s, 0, end)?;
    }
    Ok(next.prices().read())
}

/// The caller gates the switch row and charges the absent cursor probe.
/// Three fixed reads cover this cursor, CurrencySwitch and Asset. The first
/// unit also checks the count, which cannot grow in the new currency.
/// As in the numbered holder walk, stop after the unit that meets the budget.
pub(crate) fn delete_retired(
    s: &mut dyn StateWrite,
    budget: u64,
    p: &Params,
) -> Result<Option<switch::Deleted>, ExecError> {
    let key = CURSOR.to_be_bytes();
    let Some(bytes) = s.get(&key).map_err(AccessError::State)? else { return Ok(None) };
    let mut r = read(&bytes, CURSOR).map_err(|_| BAD)?;
    let mut next = r.u64().map_err(|_| BAD)?;
    let end = r.u64().map_err(|_| BAD)?;
    r.finish().map_err(|_| BAD)?;
    let step = typed::get_present::<typed::CurrencySwitch, _>(s, &keys::currency_switch(), "missing currency switch")?;
    if step.retired != ids::asset_fake6529()
        || p.currency_asset != ids::asset_6529()
        || p.system_chunk_items == 0
        || next >= end
        || end != count(s)?
    {
        return Err(BAD);
    }
    let prices = p.switch_work(p.is_linear()).ok_or(BAD)?;
    let mut work = prices.block() + prices.share();
    let mut burned = 0u128;
    for _ in 0..p.system_chunk_items {
        let entry = s.get(&registered::listed(next)).map_err(AccessError::State)?.ok_or(BAD)?;
        let mut row = read(&entry, registered::LIST).map_err(|_| BAD)?;
        let class = row.b32().map_err(|_| BAD)?;
        row.finish().map_err(|_| BAD)?;
        // The list contains only pots in the retired currency. Dated
        // classes add one lookup, including the absent case for a draft
        // whose maker withdrew it after reserving this position.
        work += if super::dated::retire(s, &class)? { p.rules.prices().read() } else { p.rules.prices().absent() };
        let amount = held_money::held(s, &class, &step.retired)?;
        if amount != 0 {
            burned = burned.checked_add(amount).ok_or(BAD)?;
            records::remove(s, &held_money::key(&class, &step.retired))?;
        }
        work += prices.number();
        next += 1;
        if next == end || work >= budget {
            break;
        }
    }
    switch::burn(s, &step.retired, burned)?;
    if next == end {
        s.delete(&key).map_err(AccessError::State)?;
    } else {
        save(s, next, end)?;
    }
    Ok(Some(switch::Deleted { work, burned, ..switch::Deleted::default() }))
}
