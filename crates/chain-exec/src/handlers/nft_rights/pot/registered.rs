//! Funds belong to their class in its original asset. A list of test
//! currency classes makes the balance of a deleted draft discoverable.
use super::*;

pub(super) const OPEN: u16 = 0x1750;
pub(super) const LIST: u16 = 0x1751;
const COUNT: u16 = 0x1752;

pub(super) fn listed(i: u64) -> Vec<u8> {
    [LIST.to_be_bytes().as_slice(), &i.to_be_bytes()].concat()
}
pub(super) fn count(s: &dyn StateView) -> Result<u64, Fail> {
    let Some(b) = get(s, &COUNT.to_be_bytes())? else {
        return Ok(0);
    };
    require(b.len() == 12 && b.starts_with(&header(COUNT)), 0x1001, 35)?;
    Ok(u64::from_be_bytes(b[4..].try_into().map_err(|_| corrupt())?))
}

pub(super) fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, p: Pot) -> Result<(), Fail> {
    let id = class_id(&p.work, p.class);
    require(cx.params.held_money && p.asset != ZERO32, 0x3491, 35)?;
    require(crate::held_money::held(s, &id, &p.asset)? == 0, 0x1003, 35)?;
    let fake = p.asset == ids::asset_fake6529();
    if fake {
        require(p.asset == cx.params.currency_asset, 0x3411, 35)?;
        let index = count(s)?;
        let n = index.checked_add(1).ok_or(Fail::field(0x3494, 35))?;
        let k = listed(index);
        require(get(s, &k)?.is_none(), 0x1003, 35)?;
        save(s, &k, Some([header(LIST), id.to_vec()].concat()))?;
        save(s, &COUNT.to_be_bytes(), Some([header(COUNT), n.to_be_bytes().to_vec()].concat()))?;
    }
    cx.meter.add(cx.params.prices().read() * if fake { 8 } else { 6 })?;
    save(s, &key(OPEN, &id), Some(p.encode()))
}

/// Earlier rehearsal cursor. The switch's own walk never reads or writes it.
#[cfg(feature = "test-clock")]
const PROGRESS: u16 = 0xe12f;
#[cfg(feature = "test-clock")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retired {
    pub next: u64,
    pub end: u64,
    pub burned: u128,
    pub work: u64,
}

/// Run only the class-fund part of a hypothetical retirement on a private
/// copy. Keep the number of items fixed across restarts, even for cancelled
/// drafts. Never pay the new currency or sweep the class's other assets.
#[cfg(feature = "test-clock")]
pub fn rehearse_retirement(
    s: &mut dyn StateWrite,
    before: &chain_tx::Rules,
    after: &chain_tx::Rules,
    budget: u64,
) -> Result<Retired, Fail> {
    if !chain_tx::actions::active(before)
        || before.network_id != after.network_id
        || !crate::switch::changes_currency(before, after)?
        || after.system_chunk_items == 0
    {
        return Err(ExecError::Invariant("class retirement outside its rehearsal").into());
    }
    let mut overlay = chain_state::state::Overlay::new(&*s);
    let end = count(&overlay)?;
    let cursor = PROGRESS.to_be_bytes();
    let mut next = match get(&overlay, &cursor)? {
        None => 0,
        Some(raw) => {
            let mut r = read(&raw, PROGRESS).map_err(|_| corrupt())?;
            let position = r.u64().map_err(|_| corrupt())?;
            if r.u64().map_err(|_| corrupt())? != end || position > end {
                return Err(corrupt().into());
            }
            r.finish().map_err(|_| corrupt())?;
            position
        }
    };
    let start = next;
    let mut burned = 0u128;
    let read = after.prices().read();
    let mut work = 2 * read;
    let per = 2 * read;
    let limit = u64::from(after.system_chunk_items);
    while next < end && next - start < limit && work + per <= budget {
        let raw = get(&overlay, &listed(next))?.ok_or_else(corrupt)?;
        let mut r = super::read(&raw, LIST).map_err(|_| corrupt())?;
        let id = r.b32().map_err(|_| corrupt())?;
        r.finish().map_err(|_| corrupt())?;
        let held = crate::held_money::held(&overlay, &id, &before.currency_asset)?;
        // One Asset read covers the sum for this block. If the next
        // funded class would exceed the work bound, leave it unmodified.
        let add = per + if held != 0 && burned == 0 { read } else { 0 };
        if work + add > budget {
            work += per;
            break;
        }
        if held != 0 {
            burned = burned.checked_add(held).ok_or_else(corrupt)?;
            save(&mut overlay, &crate::held_money::key(&id, &before.currency_asset), None)?;
        }
        work += add;
        next += 1;
    }
    if work > budget {
        return Err(ExecError::Invariant("class retirement requires two reads").into());
    }
    if start != next {
        crate::switch::burn(&mut overlay, &before.currency_asset, burned)?;
        save(
            &mut overlay,
            &cursor,
            Some([header(PROGRESS), next.to_be_bytes().to_vec(), end.to_be_bytes().to_vec()].concat()),
        )?;
        for (k, v) in overlay.into_diff() {
            save(s, &k, v)?;
        }
    }
    Ok(Retired { next, end, burned, work })
}
