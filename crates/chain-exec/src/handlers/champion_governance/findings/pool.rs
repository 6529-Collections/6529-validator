//! Explicit review volunteers only. One index per active holder. Every
//! request scans the complete generation in bounded, payer-authorized pages.
use super::*;
use crate::{
    handlers::{ai_payments, champion_lifecycle::service, network},
    money,
    params::Env,
    typed::{self, Principal, Provider, ServingKey, ServingKeyOwner},
};
use chain_state::keys;
use chain_tx::{ai_ops, champion_lifecycle::RUNNER, schema::Reader};
const POOL: u16 = 0xe16e;
pub(super) const PAGE: u32 = 8;
fn key(id: &B32, kind: u8) -> KeyBuilder {
    KeyBuilder::new(POOL).b32(id).u8(kind)
}
pub(super) fn head(s: &dyn StateWrite, id: &B32) -> Result<(u64, u32), Fail> {
    let Some(raw) = read(s, &key(id, 0).build())? else { return Ok((0, 0)) };
    let mut r = Reader::new(&raw);
    let generation = r.u64().map_err(|_| invariant())?;
    let count = r.u32().map_err(|_| invariant())?;
    r.finish().map_err(|_| invariant())?;
    Ok((generation, count))
}
pub(super) fn member(s: &dyn StateWrite, id: &B32, index: u32) -> Result<Seat, Fail> {
    let data = read(s, &key(id, 1).u32(index).build())?.ok_or_else(invariant)?;
    let entry = Seat::decode(&data)?;
    let who = entry.who;
    if who == ZERO32 || read(s, &key(id, 2).b32(&who).build())?.as_deref() != Some(&index.to_be_bytes()) {
        return Err(invariant());
    }
    Ok(entry)
}
pub(super) fn enrol(s: &mut dyn StateWrite, env: &Env<'_>, id: &B32, who: &B32, join: Option<u16>) -> Result<(), Fail> {
    let (revision, len) = head(s, id)?;
    let next = revision.checked_add(1).ok_or(Fail::field(codes::LIMIT, 0))?;
    let reverse = key(id, 2).b32(who).build();
    let prior = read(s, &reverse)?;
    let size = if let Some(index) = join {
        require(prior.is_none(), codes::ALREADY_EXISTS)?;
        let entry = seat(s, env, id, who, index)?.ok_or(Fail::field(0x311c, 1))?;
        let size = len.checked_add(1).ok_or(Fail::field(codes::LIMIT, 0))?;
        write(s, &key(id, 1).u32(len).build(), &entry.encode())?;
        write(s, &reverse, &len.to_be_bytes())?;
        size
    } else {
        let bytes = prior.ok_or(Fail::field(codes::NOT_FOUND, 0))?;
        let i = u32::from_be_bytes(bytes.try_into().map_err(|_| invariant())?);
        let last = len.checked_sub(1).ok_or_else(invariant)?;
        if i >= len || member(s, id, i)?.who != *who {
            return Err(invariant());
        }
        if i != last {
            let moved = member(s, id, last)?;
            write(s, &key(id, 1).u32(i).build(), &moved.encode())?;
            write(s, &key(id, 2).b32(&moved.who).build(), &i.to_be_bytes())?;
        }
        for k in [reverse, key(id, 1).u32(last).build()] {
            s.delete(&k).map_err(chain_state::records::AccessError::State)?;
        }
        last
    };
    write(s, &key(id, 0).build(), &[&next.to_be_bytes()[..], &size.to_be_bytes()].concat())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Seat {
    pub who: B32,
    pub wallet: B32,
    pub index: u16,
    pub key: B32,
}

/// The volunteer chooses one active serving key at enrollment. Neither
/// another key nor another address can use its authority.
pub(super) fn seat(s: &dyn StateWrite, env: &Env<'_>, id: &B32, who: &B32, index: u16) -> Result<Option<Seat>, Fail> {
    let now = env.block.time_ms;
    let p = typed::get::<Principal, _>(s, &keys::principal(who))?;
    let wallet = address_word(&p.anchor);
    if p.kind != Principal::PERSON
        || p.status != Principal::ACTIVE
        || p.is_champion()
        || wallet == ZERO32
        || money::bound_to(s, &p.anchor)? != Some(*who)
        || network::owner(s, &wallet)? != *who
        || !service::enrolled(s, id, who, RUNNER, now / DAY)?
        || barred(s, who)?
        || barred_for(s, id, who)?
    {
        return Ok(None);
    }
    let provider = typed::get::<Provider, _>(s, &keys::provider(&wallet))?;
    let b = ai_payments::bond(s, &wallet, &env.params.currency_asset)?;
    if provider.status != ai_ops::status::ACTIVE
        || provider.offers & ai_ops::offer::VM == 0
        || !provider.keys.contains(&index)
        || b.status >= 2
        || b.bond < b.bond_required
        || b.suspended_until > now
    {
        return Ok(None);
    }
    let key = typed::get::<ServingKey, _>(s, &keys::serving_key(&wallet, index))?;
    if key.public_key == ZERO32 || key.active_from > now || key.retired_at != 0 {
        return Ok(None);
    }
    let owner = typed::get::<ServingKeyOwner, _>(s, &keys::serving_key_owner(&key.public_key))?;
    if owner.provider != wallet || owner.key_index != index {
        return Err(invariant());
    }
    Ok(Some(Seat { who: *who, wallet, index, key: key.public_key }))
}

impl Seat {
    pub(super) fn encode(&self) -> Vec<u8> {
        [&self.who[..], &self.wallet, &self.index.to_be_bytes(), &self.key].concat()
    }
    pub(super) fn decode(raw: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(raw);
        let seat = Self {
            who: r.b32().map_err(|_| invariant())?,
            wallet: r.b32().map_err(|_| invariant())?,
            index: r.u16().map_err(|_| invariant())?,
            key: r.b32().map_err(|_| invariant())?,
        };
        if [seat.who, seat.wallet, seat.key].contains(&ZERO32) {
            return Err(invariant());
        }
        r.finish().map_err(|_| invariant())?;
        Ok(seat)
    }
}
