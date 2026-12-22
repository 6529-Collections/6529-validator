//! Keep the first batch each wallet posts for a completed minute.
//! A reader must check the item, its path and the age of the root.
use super::Cx;
use crate::{
    error::{ExecError, Fail},
    halt_clock::Clock,
    signer::Signer,
    typed,
};
use chain_state::{
    keys::{champion_anchor as key, family::ANCHOR as FAMILY},
    queue,
    records::{self, AccessError},
    state::{Overlay, StateView, StateWrite},
};
use chain_tx::{
    ai_channels, champion_anchor as wire, codes,
    hash::{address_word, B32, ZERO32},
    schema::Value,
};

pub(crate) const EXPIRE: u16 = 0x0f50;
const MINUTE: u64 = 60_000;
const KEEP: u64 = 7 * 86_400_000;
const BAD: ExecError = ExecError::Invariant("inconsistent Champion anchor");

typed::record! {
    /// The posting time is the block time, even after a halt.
    Entry = FAMILY;
    mode: u8 = "mode",
    root: B32 = "root",
    count: u32 = "leafCount",
    items: u64 = "itemCount",
    value: u128 = "value",
    cid: Vec<u8> = "listCid",
    posted: u64 = "postedAt",
}

fn read(s: &dyn StateView, minute: u32, poster: &B32) -> Result<Option<Entry>, ExecError> {
    let Some(raw) = s.get(&key(minute, poster)).map_err(AccessError::from)? else {
        return Ok(None);
    };
    let a: Entry = typed::from_value(&raw)?;
    if a.mode != 2
        || a.root == ZERO32
        || !(1..=wire::COUNT_LIMIT).contains(&a.count)
        || a.items != 0
        || a.value != 0
        || (!a.cid.is_empty() && !chain_tx::ids::is_cid(&a.cid))
        || !ai_channels::is_address_word(poster)
        || a.posted < (u64::from(minute) + 1) * MINUTE
    {
        return Err(BAD);
    }
    Ok(Some(a))
}

/// The caller checks both slot bounds and retention at the time of use.
/// A queued deletion can run later than the last eligible read.
pub(crate) fn champion_root(s: &dyn StateWrite, minute: u32, poster: &B32) -> Result<Option<(B32, u32, u64)>, Fail> {
    Ok(read(s, minute, poster)?.map(|a| (a.root, a.count, a.posted)))
}

pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, v: &Value) -> Result<(), Fail> {
    let a = wire::parse(v, cx.header, &cx.params.rules)?;
    let poster = &cx.header.key_id;
    if !matches!(cx.signer, Signer::PreIdentity { address } if address_word(address) == *poster) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    let now = cx.block.time_ms;
    let end = (u64::from(a.minute) + 1) * MINUTE;
    if now < end {
        return Err(Fail::field(0x3031, 2));
    }
    if now - end >= 2 * u64::from(cx.params.rules.slot_ms) {
        return Err(Fail::field(0x3032, 2));
    }
    let prices = cx.params.rules.prices();
    if champion_root(s, a.minute, poster)?.is_some() {
        cx.meter.add(prices.read().checked_sub(prices.absent()).ok_or(BAD)?)?;
        return Err(Fail::field(0x3035, 0));
    }
    let clock = Clock::read(s, now)?;
    let live = clock.live(now)?;
    cx.meter.add(if clock.halted == 0 { prices.absent() } else { prices.read() })?;
    let item = queue::Item {
        kind: EXPIRE,
        due_time: live.checked_add(KEEP).ok_or(BAD)?,
        object_ref: *poster,
        data: [&a.minute.to_be_bytes()[..], &now.to_be_bytes(), &live.to_be_bytes()].concat(),
    };
    let entry = Entry { mode: 2, root: a.root, count: a.count, items: 0, value: 0, cid: a.cid.to_vec(), posted: now };
    cx.meter.add(wire::EXPIRY_CHARGE)?;
    let mut ov = Overlay::new(&*s);
    typed::put(&mut ov, &key(a.minute, poster), &entry)?;
    queue::add(&mut ov, queue::AI_RECLAIM, live, item)?;
    for (k, value) in ov.into_diff() {
        match value {
            Some(bytes) => s.set(&k, bytes),
            None => s.delete(&k),
        }
        .map_err(AccessError::from)?;
    }
    Ok(())
}

pub(crate) fn expire(s: &mut dyn StateWrite, it: &queue::Item, live: u64) -> Result<(), ExecError> {
    let d = &it.data;
    if d.len() != 20 || it.kind != EXPIRE || it.due_time > live {
        return Err(BAD);
    }
    let minute = u32::from_be_bytes(d[..4].try_into().map_err(|_| BAD)?);
    let posted = u64::from_be_bytes(d[4..12].try_into().map_err(|_| BAD)?);
    let start = u64::from_be_bytes(d[12..].try_into().map_err(|_| BAD)?);
    let poster = &it.object_ref;
    if start > posted
        || start.checked_add(KEEP) != Some(it.due_time)
        || read(s, minute, poster)?.ok_or(BAD)?.posted != posted
    {
        return Err(BAD);
    }
    records::remove(s, &key(minute, poster))?;
    Ok(())
}

#[cfg(test)]
mod tests;
