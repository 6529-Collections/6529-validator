//! Retire original-currency funds one indexed record at a time.
//! A repeated write keeps the original position. A normal close may
//! leave a position whose record and balance are already gone.
use super::{burn, take, Deleted};
use crate::{error::ExecError, handlers::ai_payments::request};
use chain_state::{
    keys::HolderKind,
    records::AccessError,
    state::{StateError, StateView, StateWrite},
};
use chain_tx::{hash::B32, ids};

const HEAD: [u8; 2] = 0x1217u16.to_be_bytes();
const LINK: [u8; 2] = 0x1218u16.to_be_bytes();
const BAD: ExecError = ExecError::Invariant("invalid retirement index");
const CARE: u16 = 0x1739;

// The trial's switch, read through `rules::joint_version`: the first
// chain's switch, after row 19 and each row after it.
pub(super) const NEXT: u32 = 20;

pub(super) fn validate(prev: &chain_tx::rules::Rules, next: &chain_tx::rules::Rules) -> Result<(), ExecError> {
    if !chain_tx::ai_payments::preview(prev)
        || !chain_tx::ai_payments::preview(next)
        || prev.joint_version() != 19
        || next.joint_version() != NEXT
        || chain_tx::rules::joint_version(next.min_tx_rule_version) != NEXT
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
    matches!(f,
        0x1207 | 0x120d | 0x1213 | 0x1215 | 0x1216 | 0x1219 | 0x121a
        | 0x1c20..=0x1c23 | 0x1c26..=0x1c2b | 0xe140..=0xe14c | CARE
    )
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
    track_item(s, &[&k[..2], &k[34..]].concat())
}

/// A posted request has a 34-byte key with the currency in its value.
pub(crate) fn track_request(s: &mut dyn StateWrite, asset: &B32, id: &B32) -> Result<(), ExecError> {
    if *asset == ids::asset_fake6529() {
        track_item(s, &[&request::REQUEST.to_be_bytes()[..], id].concat()).map_err(AccessError::from)?;
    }
    Ok(())
}

fn track_item<S: StateWrite + ?Sized>(s: &mut S, item: &[u8]) -> Result<(), StateError> {
    let link = [&LINK[..], item].concat();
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
    s.set(&HEAD, encode(&HEAD, item))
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

/// Check a live original-currency entry whose timer ran before the
/// retirement walk reached its position. Leave ownership with that walk.
pub(crate) fn pending(s: &dyn StateView, kind: u16, id: &B32) -> Result<(), ExecError> {
    use crate::typed::{self, CurrencySwitch};
    let step =
        typed::get_present::<CurrencySwitch, _>(s, &chain_state::keys::currency_switch(), "missing currency switch")?;
    if step.retired != ids::asset_fake6529() {
        return Err(BAD);
    }
    let head = s.get(&HEAD).map_err(AccessError::State)?.ok_or(BAD)?;
    if head.len() != 38 || head[..4] != [0x12, 0x17, 0, 1] {
        return Err(BAD);
    }
    let object = [&kind.to_be_bytes()[..], id].concat();
    let link = [&LINK[..], &object].concat();
    let prev = s.get(&link).map_err(AccessError::State)?.ok_or(BAD)?;
    if prev.len() != 38 || prev[..4] != [0x12, 0x18, 0, 1] || prev[4..] == object {
        return Err(BAD);
    }
    Ok(())
}

fn retire(s: &mut dyn StateWrite, item: &[u8], asset: &B32) -> Result<u128, ExecError> {
    let f = family(item);
    let id: &B32 = item[2..].try_into().map_err(|_| BAD)?;
    if f == request::REQUEST {
        return request::retire(s, id, asset);
    }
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
        (0x1c23 | 0xe143, Some(b)) => {
            if b.len() != 80 || b[32..64] != *asset {
                return Err(BAD);
            }
            amount(&b[64..])?
        }
        (0x1c27 | 0xe147, Some(b)) => amount(b)?,
        _ => 0,
    };
    if record.is_some() {
        s.delete(&k).map_err(AccessError::from)?;
    }
    Ok(held)
}

fn pop(s: &mut dyn StateWrite, asset: &B32) -> Result<Option<u128>, ExecError> {
    let Some(h) = s.get(&HEAD).map_err(AccessError::from)? else { return Ok(None) };
    if h.len() != 38 || h[..4] != [0x12, 0x17, 0, 1] {
        return Err(BAD);
    }
    let kind = family(&h[4..]);
    if kind != request::REQUEST && !indexed(kind) {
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
/// head, link, object, two balances (or name and balance) and asset.
/// A blob step reads the empty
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{held_money, money, typed};
    use chain_econ::switch::work::Prices;
    use chain_state::{keys, state::StateView, State};

    const DEPOSIT: u128 = 100_000_000_000_000_000;

    fn ledger() -> State {
        let mut s = State::new();
        let asset = typed::Asset {
            kind: 1,
            decimals: 18,
            issued: DEPOSIT,
            cap: chain_econ::SUPPLY_CAP,
            symbol: "$fake6529".into(),
            ..Default::default()
        };
        typed::put(&mut s, &keys::asset(&ids::asset_fake6529()), &asset).unwrap();
        s
    }

    fn one(s: &mut State, amount: u128) {
        let prices = Prices::L;
        let step = run(s, u64::MAX, 1, &prices).unwrap().unwrap();
        assert_eq!(step.work, prices.block() + 6 * prices.share());
        assert_eq!(step.burned, amount);
    }

    #[test]
    fn each_audit_table_retires_locks_and_pool_once_only_in_original_currency() {
        for (lock, pool) in [(0x1c23u16, 0x1c27u16), (0xe143, 0xe147)] {
            let mut s = ledger();
            let asset = ids::asset_fake6529();
            let next = ids::asset_6529();
            for a in [asset, next] {
                let b = [&[0; 32][..], &a, &3u128.to_be_bytes()].concat();
                let key = [&lock.to_be_bytes()[..], &a, &[1; 32]].concat();
                track(&mut s, &key).unwrap();
                s.set(&key, encode(&key[..2], &b)).unwrap();
                let key = [&pool.to_be_bytes()[..], &a, &a].concat();
                for amount in [4u128, 9u128] {
                    track(&mut s, &key).unwrap();
                    s.set(&key, encode(&key[..2], &amount.to_be_bytes())).unwrap();
                }
            }
            one(&mut s, 9);
            one(&mut s, 3);
            assert!(s.get(&HEAD).unwrap().is_none());
            for a in [asset, next] {
                let key = [&pool.to_be_bytes()[..], &a, &a].concat();
                assert_eq!(s.get(&key).unwrap().is_some(), a == next);
                let key = [&lock.to_be_bytes()[..], &a, &[1; 32]].concat();
                assert_eq!(s.get(&key).unwrap().is_some(), a == next);
            }
            assert_eq!(typed::get::<typed::Asset, _>(&s, &keys::asset(&asset)).unwrap().burned, 12);
        }
    }

    #[test]
    fn request_retirement_checks_the_live_name_and_deposit_and_skips_closed_positions() {
        let mut s = ledger();
        let asset = ids::asset_fake6529();
        let (payer, name, expired, live) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let key = [&[0x12, 6][..], &live].concat();
        let reverse = [&[0x1c, 0x2f][..], &payer, &name].concat();
        let body = [
            &payer[..],
            &name,
            &[5; 32],
            &36u32.to_be_bytes(),
            &[1, 0x55, 0x12, 32],
            &[6; 32],
            &1u64.to_be_bytes(),
            &asset,
            &DEPOSIT.to_be_bytes(),
        ]
        .concat();
        s.set(&key, encode(&key[..2], &body)).unwrap();
        s.set(&reverse, encode(&reverse[..2], &live)).unwrap();
        track_request(&mut s, &ids::asset_6529(), &live).unwrap();
        assert!(s.get(&HEAD).unwrap().is_none());

        // The expired entry no longer owns its name. Retiring it must
        // leave the new owner and its escrow intact.
        track_request(&mut s, &asset, &expired).unwrap();
        money::credit(&mut s, held_money::KIND, &live, &asset, DEPOSIT).unwrap();
        one(&mut s, 0);
        assert_eq!(s.get(&reverse).unwrap().unwrap()[4..], live);
        assert_eq!(held_money::held(&s, &live, &asset).unwrap(), DEPOSIT);

        track_request(&mut s, &asset, &live).unwrap();
        let link = [&LINK[..], &key].concat();
        assert_eq!(s.get(&link).unwrap().unwrap(), encode(&LINK, &[0xff; 34]));
        for wrong in [keys::balance(held_money::KIND, &live, &asset), reverse.clone(), key.clone()] {
            let mut bad = s.copy_full();
            bad.delete(&wrong).unwrap();
            let start = bad.roots();
            assert!(pop(&mut bad, &asset).is_err());
            assert_eq!(bad.roots(), start);
        }
        one(&mut s, DEPOSIT);
        assert_eq!(held_money::held(&s, &live, &asset).unwrap(), 0);
        for k in [&HEAD[..], &key, &reverse, &link] {
            assert!(s.get(k).unwrap().is_none());
        }
        assert_eq!(typed::get::<typed::Asset, _>(&s, &keys::asset(&asset)).unwrap().burned, DEPOSIT);
    }
}
