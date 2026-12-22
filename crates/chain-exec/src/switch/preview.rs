//! Retire test funds one indexed record at a time. Only the preview clock
//! uses this index. A repeated write keeps the original position. A normal
//! close may leave a position whose record and balance are already gone.
use super::{burn, take, Deleted};
use crate::error::ExecError;
use chain_state::{
    keys::HolderKind,
    records::AccessError,
    state::{StateError, StateWrite},
};
use chain_tx::{hash::B32, ids};

const HEAD: [u8; 2] = 0x1217u16.to_be_bytes();
const LINK: [u8; 2] = 0x1218u16.to_be_bytes();
const BAD: ExecError = ExecError::Invariant("invalid retirement index");
const CARE: u16 = 0x1739;

// The trial inserts row 19 before the switch. A table that already
// includes row 19 has the same next index as the synthetic schedule.
pub(super) const NEXT: u32 = 20;

pub(super) fn validate(prev: &chain_tx::rules::Rules, next: &chain_tx::rules::Rules) -> Result<(), ExecError> {
    if !chain_tx::ai_payments::preview(prev)
        || !chain_tx::ai_payments::preview(next)
        || prev.version != 19
        || next.version != NEXT
        || next.min_tx_rule_version != NEXT
        || !super::changes_currency(prev, next)?
    {
        return Err(ExecError::Invariant("invalid preview switch"));
    }
    Ok(())
}

/// A preview bridge may have a test lock before the switch. Keep every
/// counter and close the line immediately, even if its status had changed.
pub(super) fn bridges(s: &mut dyn StateWrite, asset: &B32) -> Result<(u128, u64), ExecError> {
    use chain_tx::bridge::{kind, line_id, status};
    let n = crate::bridge::bridge_state(s)?.lines;
    if n > 8 {
        return Err(BAD);
    }
    let mut reads = 1;
    let mut total = 0u128;
    for i in 1..=n {
        let id = line_id(i as u16);
        let mut line = crate::bridge::line(s, &id)?.ok_or(BAD)?;
        reads += 1;
        if line.kind == kind::LOCKED && line.asset_id == *asset {
            line.status = status::RETIRED;
            total = total.checked_add(take(s, HolderKind::BridgeLock, &id, asset)?).ok_or(BAD)?;
            crate::typed::put(s, &chain_state::keys::bridge_line(&id), &line)?;
            reads += 1;
        }
    }
    Ok((total, reads))
}

fn family(k: &[u8]) -> u16 {
    u16::from_be_bytes([k[0], k[1]])
}

fn indexed(f: u16) -> bool {
    matches!(f, 0x1213 | 0x1215 | 0x1216 | 0x1219 | 0x121a | 0xe140..=0xe14c | CARE)
}

fn encode(tag: &[u8], data: &[u8]) -> Vec<u8> {
    [tag, &[0, 1], data].concat()
}

/// A link stores the previous family and object ID. Only the retired
/// currency needs links. Other assets and ordinary expiring escrows never
/// enter this walk. The caller writes both the object and link atomically.
pub fn track<S: StateWrite + ?Sized>(s: &mut S, k: &[u8]) -> Result<(), StateError> {
    if k.len() < 2 || !indexed(family(k)) {
        return Ok(());
    }
    if k.len() != 66 {
        return Err(StateError::BadKey);
    }
    if k[2..34] != ids::asset_fake6529() {
        return Ok(());
    }
    let item = [&k[..2], &k[34..]].concat();
    let link = [&LINK[..], &item].concat();
    if s.get(&link)?.is_some() {
        return Ok(());
    }
    let old = s.get(&HEAD)?;
    let previous = match old.as_deref() {
        None => &[0xffu8; 34][..],
        Some(h) if h.len() == 38 && h[..4] == [0x12, 0x17, 0, 1] => &h[4..],
        Some(_) => return Err(StateError::ValueFamily),
    };
    s.set(&link, encode(&LINK, previous))?;
    s.set(&HEAD, encode(&HEAD, &item))
}

/// An endowment uses the work ID for the index but a derived escrow for
/// the money. The work and its lifetime payment history survive.
pub(crate) fn care(s: &mut dyn StateWrite, asset: &B32, work: &B32) -> Result<(), ExecError> {
    track(s, &[&CARE.to_be_bytes()[..], asset, work].concat()).map_err(AccessError::from)?;
    Ok(())
}

fn amount(bytes: &[u8]) -> Result<u128, ExecError> {
    Ok(u128::from_be_bytes(bytes.try_into().map_err(|_| BAD)?))
}

fn retire(s: &mut dyn StateWrite, item: &[u8], asset: &B32) -> Result<u128, ExecError> {
    let f = family(item);
    let id: &B32 = item[2..].try_into().map_err(|_| BAD)?;
    if f == CARE {
        return take(s, HolderKind::Escrow, &ids::derived_id(id, 0, CARE), asset);
    }
    let k = [&item[..2], asset, id].concat();
    let record = s.get(&k).map_err(AccessError::from)?;
    if let Some(v) = &record {
        if v.len() < 4 || v[..2] != item[..2] || v[2..4] != [0, 1] {
            return Err(BAD);
        }
    }
    let body = record.as_ref().map(|v| &v[4..]);
    let held = match (f, body) {
        (0x1215, _) => take(s, HolderKind::Bond, id, asset)?,
        (0x1219, _) => take(s, HolderKind::PayerDeposit, id, asset)?
            .checked_add(take(s, HolderKind::TicketReserve, id, asset)?)
            .ok_or(BAD)?,
        (0xe143, Some(b)) => {
            if b.len() != 80 || b[32..64] != *asset {
                return Err(BAD);
            }
            amount(&b[64..])?
        }
        (0xe147, Some(b)) => amount(b)?,
        _ => 0,
    };
    if record.is_some() {
        s.delete(&k).map_err(AccessError::from)?;
    }
    Ok(held)
}

fn pop(s: &mut dyn StateWrite, asset: &B32) -> Result<Option<u128>, ExecError> {
    let Some(h) = s.get(&HEAD).map_err(AccessError::from)? else { return Ok(None) };
    if h.len() != 38 || h[..4] != [0x12, 0x17, 0, 1] || !indexed(family(&h[4..])) {
        return Err(BAD);
    }
    let link = [&LINK[..], &h[4..]].concat();
    let prev = s.get(&link).map_err(AccessError::from)?.ok_or(BAD)?;
    if prev.len() != 38 || prev[..4] != [0x12, 0x18, 0, 1] || prev[4..] == h[4..] {
        return Err(BAD);
    }
    let x = retire(s, &h[4..], asset)?;
    s.delete(&link).map_err(AccessError::from)?;
    if prev[4..] == [0xffu8; 34] {
        s.delete(&HEAD).map_err(AccessError::from)?;
    } else {
        s.set(&HEAD, encode(&HEAD, &prev[4..])).map_err(AccessError::from)?;
    }
    Ok(Some(x))
}

/// Bound each position by six reads at the switch table's one-read price:
/// head, link, object, two balances and asset. A blob step reads the empty
/// head, blob count, cursor, index, header and at most one chunk.
/// As in the existing deletion,
/// cut after the first unit to reach the budget or chunk size. The main
/// cursor remains in place until no preview positions are left.
pub(super) fn run(
    s: &mut dyn StateWrite,
    budget: u64,
    chunk: u64,
    prices: &chain_econ::switch::work::Prices,
) -> Result<Option<Deleted>, ExecError> {
    let asset = ids::asset_fake6529();
    let mut work = prices.block();
    let mut burned = 0u128;
    for _ in 0..chunk.max(1) {
        let x = match pop(s, &asset)? {
            Some(x) => x,
            None if crate::handlers::nft::works::retire_one(s, &asset)? => 0,
            None => {
                if work != prices.block() {
                    work += 2 * prices.share();
                }
                break;
            }
        };
        burned = burned.checked_add(x).ok_or(BAD)?;
        work += 6 * prices.share();
        if work >= budget {
            break;
        }
    }
    if work == prices.block() {
        return Ok(None);
    }
    burn(s, &asset, burned)?;
    Ok(Some(Deleted { work, burned, ..Deleted::default() }))
}
