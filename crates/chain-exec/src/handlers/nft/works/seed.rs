//! Seed commitments require the beacon schedule, the finalization time
//! and a verified output for this unit. A missing provider cannot be
//! replaced with local entropy or a time limit.
use super::*;
use chain_tx::nft_works::seed::Terms;

const TERMS: u16 = 0x1733;
const SEED: u16 = 0x1734;
const REF_COUNT: u16 = 0x1c04;
const EARLIER_TERMS: u16 = 0xe103;
const EARLIER_SEED: u16 = 0xe104;

fn terms_key(id: &B32, index: u8, active: bool) -> Vec<u8> {
    key(if active { TERMS } else { EARLIER_TERMS }, &[id, &[index]])
}

fn seed_key(id: &B32, index: u8, serial: u64, active: bool) -> Vec<u8> {
    key(if active { SEED } else { EARLIER_SEED }, &[id, &[index], &serial.to_be_bytes()])
}

pub(super) fn discard(s: &mut dyn StateWrite, id: &B32, classes: u8, active: bool) -> Result<(), Fail> {
    // Terms precede CLASS_ADD. A draft can also have terms for its next class.
    for i in 1..=classes.saturating_add(1) {
        let k = terms_key(id, i, active);
        if records::exists(&*s, &k)? {
            s.delete(&k).map_err(records::AccessError::from)?;
        }
    }
    Ok(())
}

// E109 is a fixture, never an authority for an ordinary validator.
// A network with no registered beacon refuses new commitments.
fn service_key(_parts: &[&[u8]]) -> Result<Vec<u8>, Fail> {
    #[cfg(any(test, feature = "test-clock"))]
    {
        Ok(key(0xe109, _parts))
    }
    #[cfg(not(any(test, feature = "test-clock")))]
    {
        Err(Fail::field(0x345b, 4))
    }
}

fn bad() -> ExecError {
    ExecError::Invariant("invalid NFT seed service record")
}
fn bytes<const N: usize>(v: &[u8], offset: usize) -> Result<[u8; N], Fail> {
    v.get(offset..offset + N).ok_or_else(bad)?.try_into().map_err(|_| bad().into())
}

struct Schedule {
    genesis: u64,
    period: u64,
    stride: u64,
    lead: u64,
}
fn schedule(s: &dyn StateView, network: &B32, new: bool) -> Result<Schedule, Fail> {
    let absent = Fail::field(0x345b, 4);
    let data = load(s, &service_key(&[&[1], network])?)?.ok_or(absent)?;
    if data.len() != 33 || data[0] > 1 {
        return Err(bad().into());
    }
    if new && data[0] == 0 {
        return Err(Fail::field(0x345b, 4));
    }
    let read = |offset| bytes(&data, offset).map(u64::from_be_bytes);
    let n = Schedule { genesis: read(1)?, period: read(9)?, stride: read(17)?, lead: read(25)? };
    if n.period == 0 || n.stride == 0 || n.lead == 0 {
        return Err(bad().into());
    }
    Ok(n)
}
impl Schedule {
    fn next(&self, now: u64) -> Result<u64, Fail> {
        let earliest = now.checked_add(self.lead).ok_or_else(arithmetic)?;
        let first = earliest.saturating_sub(self.genesis).div_ceil(self.period);
        first.div_ceil(self.stride).checked_mul(self.stride).and_then(|n| n.checked_add(1)).ok_or_else(arithmetic)
    }
    fn time(&self, round: u64) -> Result<u64, Fail> {
        round
            .checked_sub(1)
            .and_then(|r| r.checked_mul(self.period))
            .and_then(|t| self.genesis.checked_add(t))
            .ok_or_else(arithmetic)
    }
}

fn refs(s: &mut dyn StateWrite, network: &B32, round: u64, add: u64, active: bool) -> Result<(), Fail> {
    let k = if active {
        key(REF_COUNT, &[network, &round.to_be_bytes()])
    } else {
        service_key(&[&[5], network, &round.to_be_bytes()])?
    };
    let prev = counter_value(&*s, &k)?;
    let next = if add == 0 { prev.checked_sub(1) } else { prev.checked_add(add) }.ok_or_else(bad)?;
    if next == 0 {
        s.delete(&k).map_err(records::AccessError::from)?;
    } else {
        store(s, &k, &next.to_be_bytes())?;
    }
    Ok(())
}

pub(super) fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &Terms) -> Result<(), Fail> {
    let work = existing_work(&*s, &x.id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    let tau = cx.block.time_ms;
    let p = cx.header.principal;
    if work.status == Work::DRAFT {
        if tau >= work.expires_ms {
            return Err(Reject::new(codes::DRAFT_EXPIRED).into());
        }
        if !heirs::acts_for(&*s, cx.params, &p, &work.maker)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        }
    } else if work.status == Work::OPEN {
        let cov = covenant_of(&*s, &x.id)?;
        let coll = collection_of(&*s, &work)?;
        let power =
            in_force(&cov, coll.as_ref(), no::power::ADD_CLASS, tau).ok_or(Fail::field(codes::POWER_NOT_HELD, 1))?;
        if !heirs::acts_for(&*s, cx.params, &p, &holder_principal(power, &work))? {
            return Err(Fail::field(codes::POWER_NOT_HELD, 1));
        }
    } else {
        return Err(Reject::new(codes::WORK_NOT_OPEN).into());
    }
    if work.class_count.checked_add(1) != Some(x.index) {
        return Err(Fail::field(0x3456, 2));
    }
    if work.script_ref == ZERO32 {
        return Err(Reject::new(0x345a).into());
    }
    schedule(&*s, &x.network, true)?;
    if x.scope != 0 {
        let k = if x.scope == 1 { keys::work(&x.subject) } else { keys::collection(&x.subject) };
        if !records::exists(&*s, &k)? {
            return Err(Fail::field(codes::NOT_FOUND, 8));
        }
    }
    let mut out = vec![1];
    out.extend(x.network);
    out.push(x.facts);
    out.extend(x.category);
    out.push(x.scope);
    out.extend(x.subject);
    out.extend([0u8; 66]);
    out.extend(p);
    out.extend(tau.to_be_bytes());
    store(s, &terms_key(&x.id, x.index, chain_tx::actions::active(cx.params)), &out)
}

// Declared roles are only available with the registered seed records.
pub(crate) fn open(s: &dyn StateView, w: &Work, id: &B32, index: u8) -> Result<Terms, Fail> {
    open_for(s, w, id, index, true)
}

pub(in crate::handlers::nft) fn open_for(
    s: &dyn StateView,
    w: &Work,
    id: &B32,
    index: u8,
    active: bool,
) -> Result<Terms, Fail> {
    if w.script_ref == ZERO32 {
        return Err(Reject::new(0x345a).into());
    }
    let data = load(s, &terms_key(id, index, active))?.ok_or(Reject::new(0x345b))?;
    if data.len() != 205 || data[0] != 1 {
        return Err(bad().into());
    }
    let network = bytes(&data, 1)?;
    schedule(s, &network, true)?;
    Ok(Terms {
        id: *id,
        index,
        network,
        facts: data[33],
        category: bytes(&data, 34)?,
        scope: data[66],
        subject: bytes(&data, 67)?,
    })
}

fn facts(s: &dyn StateView, cx: &Cx<'_>, x: &Terms) -> Result<Vec<u8>, Fail> {
    if x.facts == 0 {
        return Ok(vec![0; 113]);
    }
    let p = cx.header.principal;
    let pr = typed::get::<Principal, _>(s, &keys::principal(&p))?;
    let mut reader = crate::waves::membership::Reader::for_principal(p, cx.block.time_ms, 0, cx.tdh, cx.meter);
    let tdh = if x.facts & 1 != 0 { u64::try_from(reader.cap(s)?).map_err(|_| arithmetic())? } else { 0 };
    let mut rep = 0i128;
    if x.facts & 4 != 0 && !matches!(pr.status, Principal::MERGING | Principal::MERGED) {
        for who in std::iter::once(&p).chain(&pr.merged_from) {
            let r = typed::get::<typed::RatingTotal, _>(s, &keys::rating_total(1, who, 1, &x.category))?;
            rep = rep.checked_add(r.sum).ok_or_else(arithmetic)?;
        }
        rep = rep.max(0);
    }
    let created = if x.facts & 8 != 0 { pr.created_height } else { 0 };
    let mut held = 0u128;
    if x.facts & 16 != 0 {
        for a in reader.wallets(s)? {
            let k = keys::owned(x.scope, &x.subject, &address_word(a));
            held = held.checked_add(typed::get::<Owned, _>(s, &k)?.quantity).ok_or_else(arithmetic)?;
        }
    }
    let hash = Abi::tagged("6529.NftFacts.v1")
        .bytes32(&p)
        .uint(x.facts.into())
        .uint(tdh.into())
        .uint(rep as u128)
        .bytes32(&x.category)
        .uint(created.into())
        .uint(held)
        .uint(x.scope.into())
        .bytes32(&x.subject)
        .hash();
    let mut out = p.to_vec();
    out.push(x.facts);
    out.extend(tdh.to_be_bytes());
    out.extend(rep.to_be_bytes());
    out.extend(created.to_be_bytes());
    out.extend(held.to_be_bytes());
    out.extend(hash);
    Ok(out)
}

pub(crate) fn commit(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &NftMint,
    x: &Terms,
    first: u64,
    n: u64,
    lands: &[bool],
) -> Result<(), Fail> {
    if x.facts != 0 {
        for (i, m) in o.mints.iter().enumerate() {
            let addr = word_address(&m.recipient).ok_or(Fail::field(codes::CLASS_RULE, 3))?;
            if !lands[i] || money::bound_to(&*s, &addr)? != Some(cx.header.principal) {
                return Err(rule(codes::CLASS_RULE, 3, i as u32 + 1));
            }
        }
    }
    let tau = cx.block.time_ms;
    let round = schedule(&*s, &x.network, true)?.next(tau)?;
    let mut row = vec![1];
    row.extend(x.network);
    row.extend(round.to_be_bytes());
    row.extend(cx.block.height.to_be_bytes());
    row.extend(tau.to_be_bytes());
    row.extend(cx.block.height.to_be_bytes());
    row.extend(facts(&*s, cx, x)?);
    row.extend(0u64.to_be_bytes());
    let active = chain_tx::actions::active(cx.params);
    refs(s, &x.network, round, n, active)?;
    for serial in first..first + n {
        let k = seed_key(&x.id, x.index, serial, active);
        if records::exists(&*s, &k)? {
            return Err(bad().into());
        }
        store(s, &k, &row)?;
    }
    Ok(())
}

pub(super) fn finalize(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, index: u8, serials: &[u64]) -> Result<(), Fail> {
    let w = existing_work(&*s, &id, 1)?;
    let active = chain_tx::actions::active(cx.params);
    let mut pending = false;
    let mut changed = false;
    for &serial in serials {
        let k = seed_key(&id, index, serial, active);
        let Some(mut row) = load(&*s, &k)? else { continue };
        if row.len() != 186 || !matches!(row[0], 1..=3) {
            return Err(bad().into());
        }
        if row[0] != 1 {
            continue;
        }
        pending = true;
        let network = bytes::<32>(&row, 1)?;
        let round = u64::from_be_bytes(bytes(&row, 33)?);
        let f = counter_value(&*s, &service_key(&[&[2], &row[41..49]])?)?;
        if f == 0 {
            continue;
        }
        if f < u64::from_be_bytes(bytes(&row, 49)?) || f > cx.block.time_ms {
            return Err(bad().into());
        }
        let spec = schedule(&*s, &network, false)?;
        if spec.time(round)? > cx.block.time_ms {
            continue;
        }
        if f.checked_add(cx.params.slot_ms.into()).ok_or_else(arithmetic)? > spec.time(round)? {
            let new = spec.next(cx.block.time_ms)?;
            if new <= round {
                return Err(bad().into());
            }
            refs(s, &network, new, 1, active)?;
            row[33..41].copy_from_slice(&new.to_be_bytes());
            row[41..49].copy_from_slice(&cx.block.height.to_be_bytes());
            row[49..57].copy_from_slice(&cx.block.time_ms.to_be_bytes());
        } else {
            let Some(source) = load(&*s, &service_key(&[&[3], &network, &round.to_be_bytes()])?)? else { continue };
            if !matches!(source.as_slice(), [2] | [3]) {
                return Err(bad().into());
            }
            let class = ids::derived_id(&id, index.into(), 0x1710);
            let unit = ids::derived_id(&class, serial, 0x1711);
            let rand_key = service_key(&[&[4], &network, &round.to_be_bytes(), b"NFT_SEED", &unit])?;
            let Some(output) = load(&*s, &rand_key)? else { continue };
            let random = output.try_into().map_err(|_| bad())?;
            let uk = keys::unit(&id, index, serial);
            let mut u = typed::get_present::<Unit, _>(&*s, &uk, "a seed without a unit")?;
            if u.seed_state != 1 {
                return Err(bad().into());
            }
            u.seed = Abi::tagged("6529.NftSeed.v1").bytes32(&random).bytes32(&bytes(&row, 146)?).hash();
            u.seed_state = source[0];
            u.unit_manifest = Abi::tagged("6529.NftUnitContent.v1").bytes32(&w.script_ref).bytes32(&u.seed).hash();
            u.history_root = event_root(
                &u.history_root,
                36,
                cx.block.time_ms,
                cx.tx_id,
                &cx.header.principal,
                &u.seed,
                source[0].into(),
                round.into(),
            );
            typed::put(s, &uk, &u)?;
            row[0] = source[0];
            row[178..186].copy_from_slice(&cx.block.height.to_be_bytes());
        }
        refs(s, &network, round, 0, active)?;
        store(s, &k, &row)?;
        changed = true;
    }
    if !changed {
        return Err(Reject::new(if pending { 0x345c } else { codes::NO_CHANGE }).into());
    }
    Ok(())
}
