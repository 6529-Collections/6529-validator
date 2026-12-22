//! Preserve every statement. Lists show only the claims their lane admits.
use super::*;
use crate::handlers::market::{unit_bind, unit_id, work_bind};
use crate::typed::{Care, RatingTotal};
use chain_tx::hash::keccak256;
use chain_tx::nft_works::claims::Claim;

fn limit(cx: &Cx<'_>) -> usize {
    if cx.params.joint_19() {
        cx.params.max_attest_slots.into()
    } else {
        16
    }
}
const INVALID: ExecError = ExecError::Invariant("invalid NFT attestation record");
fn obj(cx: &Cx<'_>, id: &B32) -> Vec<u8> {
    if cx.params.joint_19() {
        keys::nft_attestation(id)
    } else {
        key(0xe10b, &[id])
    }
}
fn issuer(cx: &Cx<'_>, p: &B32, id: &B32, schema: u16) -> Vec<u8> {
    if cx.params.joint_19() {
        keys::nft_attest_by(p, id, schema)
    } else {
        key(0xe10d, &[p, id, &schema.to_be_bytes()])
    }
}
fn list(cx: &Cx<'_>, subject: u8, id: &B32, lane: u8) -> Vec<u8> {
    if cx.params.joint_19() {
        keys::nft_attest_list(subject, id, lane)
    } else {
        key(0xe10c, &[&[subject], id, &[lane]])
    }
}
fn fixed<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().expect("checked fixed field width")
}

fn open(s: &dyn StateView, cx: &Cx<'_>, id: &B32, field: u32) -> Result<Work, Fail> {
    let work = existing_work(s, id, field)?;
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, field));
    }
    if work.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, field));
    }
    Ok(work)
}

pub fn catalogue(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, status: u8, note: B32) -> Result<(), Fail> {
    let p = cx.header.principal;
    let mut work = open(s, cx, &id, 1)?;
    let k = if cx.params.joint_19() { keys::nft_catalogue(&p, &id) } else { key(0xe10e, &[&p, &id]) };
    let index = if let Some(old) = load(s, &k)? {
        if old.len() != 45 {
            return Err(INVALID.into());
        }
        if old[0] == status && old[9..41] == note {
            return Err(Reject::new(codes::NO_CHANGE).into());
        }
        u32::from_be_bytes(fixed(&old[41..]))
    } else {
        let counter = if cx.params.joint_19() { keys::nft_count(2, &p, 0) } else { key(0xe108, &[&[2], &p, &[0]]) };
        let n = counter_value(s, &counter)?;
        if n >= u64::from(u32::MAX) {
            return Err(Fail::field(codes::LIMIT, 1));
        }
        store(
            s,
            &if cx.params.joint_19() {
                keys::nft_catalogue_at(&p, n as u32)
            } else {
                key(0xe10f, &[&p, &(n as u32).to_be_bytes()])
            },
            &id,
        )?;
        store(s, &counter, &(n + 1).to_be_bytes())?;
        n as u32
    };
    let aliases = heirs::aliases(s, cx.params, &p)?;
    if work.creators.iter().any(|c| *c == p || aliases.contains(c)) {
        work.provenance_root =
            event_root(&work.provenance_root, 43, cx.block.time_ms, cx.tx_id, &p, &note, status.into(), 0);
        typed::put(s, &keys::work(&id), &work)?;
    }
    let mut row = vec![status];
    row.extend(cx.block.time_ms.to_be_bytes());
    row.extend(note);
    row.extend(index.to_be_bytes());
    store(s, &k, &row)
}

struct Record(Vec<u8>);
impl Record {
    fn read(s: &dyn StateView, cx: &Cx<'_>, id: &B32) -> Result<Self, Fail> {
        let r = load(s, &obj(cx, id))?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
        if r.len() < 207 || r.len() != 207 + u32::from_be_bytes(fixed(&r[203..207])) as usize {
            return Err(INVALID.into());
        }
        Ok(Self(r))
    }
    fn issuer(&self) -> B32 {
        fixed(&self.0[..32])
    }
    fn work(&self) -> B32 {
        fixed(&self.0[33..65])
    }
    fn serial(&self) -> u64 {
        u64::from_be_bytes(fixed(&self.0[66..74]))
    }
    fn schema(&self) -> u16 {
        u16::from_be_bytes(fixed(&self.0[74..76]))
    }
    fn lane(&self) -> u8 {
        self.0[76]
    }
    fn subject(&self) -> B32 {
        if self.0[32] == 1 {
            self.work()
        } else {
            unit_id(&self.work(), self.0[65], self.serial())
        }
    }
    fn list(&self, cx: &Cx<'_>) -> Vec<u8> {
        list(cx, self.0[32], &self.subject(), self.lane())
    }
    fn revoked(&self) -> bool {
        self.0[129..137] != [0; 8]
    }
    fn listed(&self) -> bool {
        self.0[138] != 0
    }
    fn dead(&self, t: u64) -> bool {
        let end = u64::from_be_bytes(fixed(&self.0[121..129]));
        self.revoked() || end != 0 && end <= t
    }
}
fn by(s: &dyn StateView, k: &[u8]) -> Result<(B32, u32), Fail> {
    match load(s, k)? {
        Some(b) if b.len() == 36 => Ok((fixed(&b[..32]), u32::from_be_bytes(fixed(&b[32..])))),
        Some(_) => Err(INVALID.into()),
        None => Ok((ZERO32, 0)),
    }
}
type Slot = (B32, B32, u16);
fn slots(s: &dyn StateView, k: &[u8]) -> Result<Vec<Slot>, Fail> {
    let Some(b) = load(s, k)? else { return Ok(vec![]) };
    if b.len() < 4 {
        return Err(INVALID.into());
    }
    let n = u32::from_be_bytes(fixed(&b[..4])) as usize;
    if n > 32 || b.len() != 4 + 66 * n {
        return Err(INVALID.into());
    }
    Ok(b[4..]
        .chunks_exact(66)
        .map(|r| (fixed(&r[..32]), fixed(&r[32..64]), u16::from_be_bytes(fixed(&r[64..]))))
        .collect())
}
fn save(s: &mut dyn StateWrite, k: &[u8], v: &[Slot]) -> Result<(), Fail> {
    if v.is_empty() && k.starts_with(&keys::family::ATTEST_LIST.to_be_bytes()) {
        records::remove(s, k)?;
        return Ok(());
    }
    let mut data = (v.len() as u32).to_be_bytes().to_vec();
    for (id, p, sc) in v {
        data.extend(id);
        data.extend(p);
        data.extend(sc.to_be_bytes());
    }
    store(s, k, &data)
}
fn unlist(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(), Fail> {
    let mut old = Record::read(s, cx, id)?;
    old.0[138] = 0;
    store(s, &obj(cx, id), &old.0)
}
fn reputation(s: &dyn StateView, p: &B32, lane: u8) -> Result<i128, Fail> {
    let who = typed::get::<Principal, _>(s, &keys::principal(p))?;
    if matches!(who.status, Principal::MERGING | Principal::MERGED) {
        return Ok(0);
    }
    let cat = ids::category_id(if lane == 2 { "art authentication" } else { "conservation" });
    let mut score = 0i128;
    for id in std::iter::once(p).chain(who.merged_from.iter()) {
        let sum = typed::get::<RatingTotal, _>(s, &keys::rating_total(1, id, 1, &cat))?.sum;
        score = score.checked_add(sum).ok_or_else(arithmetic)?;
    }
    Ok(score.max(0))
}

fn insert_ranked(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    x: &Claim,
    slot: Slot,
    subject: B32,
    own: Option<B32>,
) -> Result<(), Fail> {
    let key = list(cx, x.subject, &subject, x.lane);
    let mut v = slots(s, &key)?;
    if own.is_none() && x.slot == 255 {
        if v.len() >= limit(cx) {
            return Err(Fail::field(0x3464, 12));
        }
    } else {
        let i = x.slot as usize;
        if i >= v.len() || own.map_or(v.len() < limit(cx), |id| id != v[i].0) {
            return Err(Fail::field(0x3465, 12));
        }
        if v[i].0 != x.expect {
            return Err(Fail::field(0x3465, 13));
        }
        if own.is_none() && !Record::read(s, cx, &x.expect)?.dead(cx.block.time_ms) {
            let ranks = v.iter().map(|t| reputation(s, &t.1, x.lane)).collect::<Result<Vec<_>, _>>()?;
            if ranks.iter().enumerate().any(|(j, r)| *r < ranks[i] || *r == ranks[i] && j > i)
                || reputation(s, &slot.1, x.lane)? <= ranks[i]
            {
                return Err(Fail::field(0x3466, 12));
            }
        }
        unlist(s, cx, &x.expect)?;
        v.remove(i);
    }
    v.push(slot);
    save(s, &key, &v)
}

pub fn attest(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &Claim, wallet: B32) -> Result<(), Fail> {
    let p = cx.header.principal;
    let tau = cx.block.time_ms;
    let w = open(s, cx, &x.work, 2)?;
    let work_hash = work_bind(&x.work, &w);
    let (subject, bind, unit) = if x.subject == 1 {
        (x.work, work_hash, None)
    } else {
        let k = keys::unit(&x.work, x.index, x.serial);
        if !records::exists(s, &k)? {
            return Err(Fail::field(codes::NOT_FOUND, 4));
        }
        let u = typed::get::<Unit, _>(s, &k)?;
        (unit_id(&x.work, x.index, x.serial), unit_bind(&work_hash, x.index, x.serial, &u), Some(u))
    };
    if bind != x.bind {
        return Err(Fail::field(codes::STALE_VERSION, 6));
    }
    if x.expiry != 0 && x.expiry <= tau {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 7));
    }
    let k = issuer(cx, &p, &subject, x.schema);
    let (previous, count) = by(s, &k)?;
    if x.lane == 4 {
        let held = if let Some(u) = unit {
            u.status == Unit::HELD && u.holder == wallet
        } else {
            typed::get::<Owned, _>(s, &keys::owned(Owned::WORK, &x.work, &wallet))?.quantity > 0
        };
        if !held {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 5));
        }
        let n = count.checked_add(1).ok_or(Fail::field(codes::LIMIT, 5))?;
        let head = Abi::tagged("6529.NftRegistrar.v1")
            .bytes32(&previous)
            .uint(tau.into())
            .bytes32(&bind)
            .bytes32(&x.doc)
            .bytes32(&x.reference)
            .bytes32(&keccak256(&x.data))
            .hash();
        return store(s, &k, &[&head[..], &n.to_be_bytes()].concat());
    }
    if x.lane == 5 {
        let cited = open(s, cx, &x.reference, 10)?;
        let aliases = heirs::aliases(s, cx.params, &p)?;
        if !cited.creators.iter().any(|c| *c == p || aliases.contains(c)) {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 10));
        }
    }
    let mut own = None;
    if previous != ZERO32 {
        let old = Record::read(s, cx, &previous)?;
        if !old.dead(tau) {
            return Err(Reject::new(0x3463).into());
        }
        if old.listed() {
            own = Some(previous);
        }
    }
    let id = ids::object_id(cx.tx_id, 0, 0x173b);
    if records::exists(s, &obj(cx, &id))? {
        return Err(Reject::new(codes::ALREADY_EXISTS).into());
    }
    let version = typed::get::<Care, _>(s, &keys::care(&x.work))?.offers.checked_add(1).ok_or_else(arithmetic)?;
    let listed = matches!(x.lane, 2 | 3);
    if listed {
        insert_ranked(s, cx, x, (id, p, x.schema), subject, own)?;
    }
    let mut r = p.to_vec();
    r.push(x.subject);
    r.extend(x.work);
    r.push(x.index);
    r.extend(x.serial.to_be_bytes());
    r.extend(x.schema.to_be_bytes());
    r.push(x.lane);
    r.extend(bind);
    r.extend(version.to_be_bytes());
    r.extend(tau.to_be_bytes());
    r.extend(x.expiry.to_be_bytes());
    r.extend([0; 8]);
    r.extend([x.revocable, u8::from(listed)]);
    r.extend(x.doc);
    r.extend(x.reference);
    r.extend((x.data.len() as u32).to_be_bytes());
    r.extend(&x.data);
    store(s, &obj(cx, &id), &r)?;
    store(s, &k, &[&id[..], &[0; 4]].concat())
}

pub fn revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, slot: u8) -> Result<(), Fail> {
    let mut r = Record::read(s, cx, &id)?;
    if !heirs::acts_for(s, cx.params, &cx.header.principal, &r.issuer())? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if r.0[137] == 0 {
        return Err(Reject::new(0x3467).into());
    }
    if r.revoked() {
        return Err(Reject::new(codes::NO_CHANGE).into());
    }
    if r.listed() {
        let key = r.list(cx);
        let mut v = slots(s, &key)?;
        if v.get(slot as usize).is_none_or(|t| t.0 != id) {
            return Err(Fail::field(0x3465, 2));
        }
        v.remove(slot as usize);
        save(s, &key, &v)?;
    } else if slot != 255 {
        return Err(Fail::field(0x3465, 2));
    }
    let k = issuer(cx, &r.issuer(), &r.subject(), r.schema());
    if by(s, &k)?.0 == id {
        s.delete(&k).map_err(records::AccessError::from)?;
    }
    r.0[129..137].copy_from_slice(&cx.block.time_ms.to_be_bytes());
    r.0[138] = 0;
    store(s, &obj(cx, &id), &r.0)
}

pub fn accept(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    show: bool,
    slot: u8,
    replace: B32,
    wallet: Option<B32>,
) -> Result<(), Fail> {
    let mut r = Record::read(s, cx, &id)?;
    if r.lane() != 1 {
        return Err(Reject::new(0x3468).into());
    }
    let mut w = existing_work(s, &r.work(), 1)?;
    if retired(cx, &w.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    let p = cx.header.principal;
    let unit = if r.0[32] == 1 {
        if !heirs::acts_for(s, cx.params, &p, w.creators.first().unwrap_or(&ZERO32))? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        }
        None
    } else {
        let k = keys::unit(&r.work(), r.0[65], r.serial());
        let u = typed::get::<Unit, _>(s, &k)?;
        // A member signing for a shared account cannot lend it their own unit.
        if u.status != Unit::HELD || Some(u.holder) != wallet {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        }
        Some((k, u))
    };
    let key = r.list(cx);
    let mut v = slots(s, &key)?;
    let i = slot as usize;
    if show {
        if r.listed() {
            return Err(Reject::new(codes::NO_CHANGE).into());
        }
        if r.dead(cx.block.time_ms) {
            return Err(Reject::new(0x346a).into());
        }
        let insert = (id, r.issuer(), r.schema());
        if slot == 255 {
            if v.len() >= limit(cx) {
                return Err(Fail::field(0x3464, 3));
            }
            v.push(insert);
        } else {
            if i >= v.len() {
                return Err(Fail::field(0x3465, 3));
            }
            if v[i].0 != replace {
                return Err(Fail::field(0x3465, 4));
            }
            unlist(s, cx, &replace)?;
            v[i] = insert;
        }
    } else {
        if v.get(i).is_none_or(|t| t.0 != id) {
            return Err(Fail::field(0x3465, 3));
        }
        v.remove(i);
    }
    let advance =
        |root: &B32| event_root(root, 42, cx.block.time_ms, cx.tx_id, &p, &id, r.schema().into(), u128::from(show));
    if let Some((k, mut u)) = unit {
        u.history_root = advance(&u.history_root);
        typed::put(s, &k, &u)?;
    } else {
        w.provenance_root = advance(&w.provenance_root);
        typed::put(s, &keys::work(&r.work()), &w)?;
    }
    r.0[138] = u8::from(show);
    store(s, &obj(cx, &id), &r.0)?;
    save(s, &key, &v)
}
