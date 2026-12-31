//! NF9.9. Visit the original currency's NFT account holders after
//! StandingRetirement and before the other deletion walks. The ordinary
//! CurrencySwitch cursor stays in place until this list is exhausted.
use super::{burn, take, CurrencySwitch, Deleted, Rules};
use crate::{handlers::beyond::fund, typed, ExecError, Params};
use chain_econ::switch::work::Prices;
use chain_state::{
    keys::{self, HolderKind},
    records::AccessError,
    state::StateWrite,
};
use chain_tx::{ids, rules::FIRST_CHAIN_SWITCH_RULE_VERSION};

const KEY: [u8; 2] = 0x1c03u16.to_be_bytes();
const BAD: ExecError = ExecError::Invariant("invalid NFT account retirement cursor");

/// The switch inherits the predecessor's definition but closes the two
/// operations that append accounts. No later row gets this walk implicitly.
pub(super) fn eligible(r: &Rules) -> bool {
    r.version == FIRST_CHAIN_SWITCH_RULE_VERSION
        && r.joint_19()
        && [0x1880, 0x1884].iter().all(|&op| r.runs(op, 1) && !r.accepts_op(op, 1))
}

fn save(s: &mut dyn StateWrite, next: u64, stop: u64) -> Result<(), ExecError> {
    let mut row = Vec::with_capacity(20);
    row.extend_from_slice(&KEY);
    row.extend_from_slice(&1u16.to_be_bytes());
    row.extend_from_slice(&next.to_be_bytes());
    row.extend_from_slice(&stop.to_be_bytes());
    s.set(&KEY, row).map_err(AccessError::State)?;
    Ok(())
}

pub(super) fn begin(s: &mut dyn StateWrite, prev: &Rules, next: &Rules) -> Result<u64, ExecError> {
    if !eligible(next) || prev.network_id != next.network_id || !super::changes_currency(prev, next)? {
        return Err(ExecError::Invariant("no matching switch for NFT accounts"));
    }
    let stop = fund::retirement_count(s)?;
    if stop != 0 {
        save(s, 0, stop)?;
    }
    Ok(next.prices().read())
}

/// Three fixed reads cover AccountRetirement, CurrencySwitch and Asset.
/// The 1,500 RU base unit uses the same three-read table as a numbered
/// holder. The count read for the first unit checks the immutable bound.
/// Every unit looks up the index and the balance, including empty positions.
pub(super) fn run(
    s: &mut dyn StateWrite,
    budget: u64,
    p: &Params,
    prices: &Prices,
) -> Result<Option<Deleted>, ExecError> {
    let Some(row) = s.get(&KEY).map_err(AccessError::State)? else { return Ok(None) };
    if row.len() != 20 || row[..2] != KEY || row[2..4] != [0, 1] {
        return Err(BAD);
    }
    let mut next = u64::from_be_bytes(row[4..12].try_into().map_err(|_| BAD)?);
    let stop = u64::from_be_bytes(row[12..].try_into().map_err(|_| BAD)?);
    let switch = typed::get_present::<CurrencySwitch, _>(s, &keys::currency_switch(), "missing currency switch")?;
    if switch.retired != ids::asset_fake6529()
        || p.currency_asset != ids::asset_6529()
        || p.system_chunk_items == 0
        || next >= stop
        || stop != fund::retirement_count(s)?
    {
        return Err(BAD);
    }
    let mut work = prices.block() + prices.share();
    let mut burned = 0u128;
    for _ in 0..p.system_chunk_items {
        let holder = fund::retirement_holder(s, next)?;
        let amount = take(s, HolderKind::Escrow, &holder, &switch.retired)?;
        burned = burned.checked_add(amount).ok_or(ExecError::Invariant("NFT account retirement overflow"))?;
        work += prices.number();
        next += 1;
        if next == stop || work >= budget {
            break;
        }
    }
    burn(s, &switch.retired, burned)?;
    if next == stop {
        s.delete(&KEY).map_err(AccessError::State)?;
    } else {
        save(s, next, stop)?;
    }
    Ok(Some(Deleted { work, burned, ..Deleted::default() }))
}
