//! The first amendment reveals the charter committed at creation. Only its
//! founder can tighten caps. Resignation never erases the founding record.
use super::Cx;
use crate::{
    error::{ExecError, Fail},
    signer::Signer,
    typed::{self, Champion, Principal, Provider},
};
use chain_state::{
    keys,
    records::{self, AccessError},
    state::StateWrite,
};
use chain_tx::{
    ai_ops,
    champion_lifecycle::{self as ch, Change, Charter},
    champions::DAY_MS,
    codes,
    hash::{address_word, B32},
    schema::Value,
};

const LIFE: u16 = 0xe150;
const ROLE: u16 = 0xe151;
const HISTORY: u16 = 0xe152;
fn corrupt() -> Fail {
    ExecError::Invariant("invalid champion lifecycle record").into()
}
fn key(f: u16, id: &B32, tail: &[u8]) -> Vec<u8> {
    [&f.to_be_bytes()[..], id, tail].concat()
}
fn read(s: &dyn chain_state::state::StateView, k: &[u8]) -> Result<Option<Vec<u8>>, Fail> {
    let Some(v) = s.get(k).map_err(AccessError::State)? else { return Ok(None) };
    if v.len() < 4 || v[..2] != k[..2] || v[2..4] != [0, 1] {
        return Err(corrupt());
    }
    Ok(Some(v[4..].to_vec()))
}
fn save(s: &mut dyn StateWrite, k: &[u8], bytes: &[u8]) -> Result<(), Fail> {
    s.set(k, [&k[..2], &[0, 1], bytes].concat()).map_err(AccessError::State)?;
    Ok(())
}
fn take<const N: usize>(v: &mut &[u8]) -> Result<[u8; N], Fail> {
    let (a, b) = v.split_at_checked(N).ok_or_else(corrupt)?;
    *v = b;
    a.try_into().map_err(|_| corrupt())
}
fn flag(v: &mut &[u8]) -> Result<bool, Fail> {
    match take::<1>(v)?[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(corrupt()),
    }
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Life {
    pub version: u32,
    pub resigned: bool,
    pub dissolved: bool,
    pub charter: B32,
    pub constitution: B32,
    pub rules: Charter,
}
impl Life {
    fn bytes(&self) -> Vec<u8> {
        let mut value = self.version.to_be_bytes().to_vec();
        value.extend([u8::from(self.resigned), u8::from(self.dissolved)]);
        value.extend(self.rules.bytes());
        value
    }
    fn decode(mut v: &[u8]) -> Result<Self, Fail> {
        let version = u32::from_be_bytes(take(&mut v)?);
        let resigned = flag(&mut v)?;
        let dissolved = flag(&mut v)?;
        let rules = Charter {
            document: take(&mut v)?,
            constitution: take(&mut v)?,
            kind: take::<1>(&mut v)?[0],
            mutable: flag(&mut v)?,
            post_limit: u16::from_be_bytes(take(&mut v)?),
            per_act: u128::from_be_bytes(take(&mut v)?),
            per_day: u128::from_be_bytes(take(&mut v)?),
            recipient: take(&mut v)?,
            dissolve_at: u64::from_be_bytes(take(&mut v)?),
            destination: take(&mut v)?,
            elector: take(&mut v)?,
        };
        if version == 0 || !rules.valid() || !v.is_empty() {
            return Err(corrupt());
        }
        Ok(Self { version, resigned, dissolved, charter: rules.commitment(), constitution: rules.constitution, rules })
    }
}
pub fn current(s: &dyn chain_state::state::StateView, id: &B32) -> Result<Life, Fail> {
    read(s, &key(LIFE, id, &[]))?.map_or_else(|| Ok(Life::default()), |v| Life::decode(&v))
}
pub fn legacy_update(s: &dyn StateWrite, id: &B32) -> Result<(), Fail> {
    if current(s, id)?.version != 0 {
        return Err(Fail::field(0x3105, 1));
    }
    Ok(())
}
fn role_key(id: &B32, who: &B32, role: u16) -> Vec<u8> {
    key(ROLE, id, &[&role.to_be_bytes()[..], who].concat())
}
#[derive(Default)]
struct Role {
    version: u32,
    epoch: u64,
    before: bool,
    after: bool,
}
impl Role {
    fn load(s: &dyn StateWrite, k: &[u8]) -> Result<Self, Fail> {
        let Some(bytes) = read(s, k)? else { return Ok(Self::default()) };
        let mut v = bytes.as_slice();
        let r = Self {
            version: u32::from_be_bytes(take(&mut v)?),
            epoch: u64::from_be_bytes(take(&mut v)?),
            before: flag(&mut v)?,
            after: flag(&mut v)?,
        };
        if r.version == 0 || !v.is_empty() {
            return Err(corrupt());
        }
        Ok(r)
    }
    fn at(&self, epoch: u64) -> bool {
        if self.epoch <= epoch {
            self.after
        } else {
            self.before
        }
    }
}
pub fn active_role(s: &dyn StateWrite, id: &B32, who: &B32, role: u16, epoch: u64) -> Result<bool, Fail> {
    let life = current(s, id)?;
    Ok(life.version > 0 && !life.dissolved && Role::load(s, &role_key(id, who, role))?.at(epoch))
}
fn bonded(s: &dyn StateWrite, cx: &Cx<'_>, account: &B32) -> Result<(), Fail> {
    let b = super::ai_payments::bond(s, account, &cx.params.currency_asset)?;
    if b.status >= 2 || b.bond < b.bond_required || b.suspended_until > cx.block.time_ms {
        return Err(Fail::field(0x311c, 1));
    }
    Ok(())
}
fn provider(s: &dyn StateWrite, cx: &Cx<'_>, address: &[u8; 20]) -> Result<(), Fail> {
    bonded(s, cx, &address_word(address))?;
    let p = typed::get::<Provider, _>(s, &keys::provider(&address_word(address)))?;
    if p.status != ai_ops::status::ACTIVE || p.offers & ai_ops::offer::VM == 0 || p.keys.is_empty() {
        return Err(Fail::field(0x311c, 1));
    }
    Ok(())
}
const DRAW: u16 = 0xe154;
const MAX_POOL: usize = 8;
fn pool(s: &dyn StateWrite, id: &B32, role: u16) -> Result<Vec<B32>, Fail> {
    let Some(v) = read(s, &key(DRAW, id, &role.to_be_bytes()))? else { return Ok(Vec::new()) };
    if v.is_empty() || v.len() % 32 != 0 || v.len() > MAX_POOL * 32 {
        return Err(corrupt());
    }
    let mut members = vec![];
    for b in v.chunks_exact(32) {
        let who: B32 = b.try_into().map_err(|_| corrupt())?;
        if who == [0; 32] || members.last().is_some_and(|prev| *prev >= who) {
            return Err(corrupt());
        }
        members.push(who);
    }
    Ok(members)
}
fn enroll_pool(s: &mut dyn StateWrite, id: &B32, role: u16, who: &B32, epoch: u64) -> Result<(), Fail> {
    let mut members = pool(s, id, role)?;
    if members.contains(who) {
        return Ok(());
    }
    if members.len() == MAX_POOL {
        let mut keep = vec![];
        for old in members {
            let r = Role::load(s, &role_key(id, &old, role))?;
            if r.at(epoch) || r.after {
                keep.push(old)
            }
        }
        members = keep;
    }
    if members.len() >= MAX_POOL {
        return Err(Fail::field(0x3103, 1));
    }
    members.push(*who);
    members.sort_unstable();
    save(s, &key(DRAW, id, &role.to_be_bytes()), &members.concat())
}
/// A registration does not keep a paused provider eligible.
pub fn eligible(s: &dyn StateWrite, id: &B32, who: &B32, role: u16, epoch: u64) -> Result<bool, Fail> {
    if !active_role(s, id, who, role, epoch)? || super::champion_governance::barred(s, who)? {
        return Ok(false);
    }
    let user = typed::get::<Principal, _>(s, &keys::principal(who))?;
    if user.kind != Principal::PERSON || user.status != Principal::ACTIVE || user.is_champion() {
        return Ok(false);
    }
    let p = typed::get::<Provider, _>(s, &keys::provider(&address_word(&user.anchor)))?;
    Ok(p.status == ai_ops::status::ACTIVE && p.offers & ai_ops::offer::VM != 0 && !p.keys.is_empty())
}
/// Test fixtures draw once per day from a sorted, bounded set. No caller
/// supplies the result. A missing provider blocks the act until the next wake.
pub fn draw(s: &dyn StateWrite, id: &B32, role: u16, wake: u64, exclude: &B32) -> Result<B32, Fail> {
    let mut candidates = vec![];
    for who in pool(s, id, role)? {
        if who != *exclude
            && !super::champion_governance::barred(s, &who)?
            && Role::load(s, &role_key(id, &who, role))?.at(wake)
        {
            candidates.push(who)
        }
    }
    if candidates.len() < 3 {
        return Err(Fail::field(0x3119, 1));
    }
    let digest = chain_tx::hash::keccak256_parts(&[
        b"6529/champion/fixture/draw/v1",
        id,
        &role.to_be_bytes(),
        &wake.to_be_bytes(),
    ]);
    let index = u64::from_be_bytes(digest[..8].try_into().map_err(|_| corrupt())?) % candidates.len() as u64;
    let who = candidates[index as usize];
    if !eligible(s, id, &who, role, wake)? {
        return Err(Fail::field(0x311c, 1));
    }
    Ok(who)
}
fn role(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, id: &B32, version: u32, enabled: bool) -> Result<(), Fail> {
    let k = role_key(id, &cx.header.principal, code);
    let old = Role::load(s, &k)?;
    if version != old.version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if old.after == enabled {
        return Err(Fail::field(0x3103, 3));
    }
    let epoch = cx.block.time_ms / DAY_MS;
    if enabled && code != ch::EXECUTOR {
        let pr = typed::get::<Principal, _>(s, &keys::principal(&cx.header.principal))?;
        let p = typed::get::<Provider, _>(s, &keys::provider(&address_word(&pr.anchor)))?;
        if p.status == ai_ops::status::ACTIVE && p.offers & ai_ops::offer::VM != 0 && !p.keys.is_empty() {
            enroll_pool(s, id, code, &cx.header.principal, epoch)?;
        }
    }
    let mut bytes = version.checked_add(1).ok_or_else(|| Fail::field(codes::STALE_VERSION, 2))?.to_be_bytes().to_vec();
    bytes.extend((epoch + 1).to_be_bytes());
    bytes.extend([u8::from(old.at(epoch)), u8::from(enabled)]);
    save(s, &k, &bytes)
}
fn amend(life: &Life, record: &Champion, c: &Charter) -> Result<(), Fail> {
    if life.version == 0 {
        if c.commitment() != record.charter_hash {
            return Err(Fail::field(0x3104, 3));
        }
        if c.per_day > record.daily_out_cap {
            return Err(Fail::field(0x3105, 9));
        }
    } else {
        let old = &life.rules;
        if !old.mutable
            || old == c
            || c.per_act > old.per_act
            || c.per_day > old.per_day
            || c.kind != old.kind
            || c.destination != old.destination
            || c.dissolve_at != old.dissolve_at
            || c.constitution != old.constitution
            || c.elector != old.elector
            || c.recipient != old.recipient
        {
            return Err(Fail::field(0x3105, 3));
        }
    }
    Ok(())
}
const MANDATES: u16 = 0xe153;
fn mandate(s: &dyn StateWrite, id: &B32) -> Result<Option<(u32, ch::Mandate)>, Fail> {
    let Some(bytes) = read(s, &key(MANDATES, id, &[]))? else { return Ok(None) };
    let mut b = bytes.as_slice();
    let version = u32::from_be_bytes(take(&mut b)?);
    let m = ch::Mandate {
        sequence: u32::from_be_bytes(take(&mut b)?),
        recipient: take(&mut b)?,
        per_act: u128::from_be_bytes(take(&mut b)?),
        per_day: u128::from_be_bytes(take(&mut b)?),
        expires: u64::from_be_bytes(take(&mut b)?),
    };
    if version == 0 || !m.valid() || (m.sequence == 1 && m.expires == 0) || !b.is_empty() {
        return Err(corrupt());
    }
    Ok(Some((version, m)))
}
fn grants_to(m: &ch::Mandate, rules: &Charter) -> bool {
    rules.kind == 4 && m.recipient == rules.recipient
}

fn within_limits(m: &ch::Mandate, rules: &Charter) -> bool {
    m.per_act <= rules.per_act && m.per_day <= rules.per_day
}

fn check_mandate_version(version: u32, m: &ch::Mandate, life: &Life) -> Result<(), Fail> {
    // A later charter can lower the limits but cannot change the recipient or kind.
    if version > life.version
        || !grants_to(m, &life.rules)
        || (version == life.version && !within_limits(m, &life.rules))
    {
        return Err(corrupt());
    }
    Ok(())
}
pub fn active_mandate(s: &dyn StateWrite, id: &B32, now: u64) -> Result<Option<ch::Mandate>, Fail> {
    let Some((version, m)) = mandate(s, id)? else { return Ok(None) };
    let life = current(s, id)?;
    check_mandate_version(version, &m, &life)?;
    Ok((version == life.version && !life.dissolved && now < m.expires).then_some(m))
}
fn decision(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    life: &Life,
    proposal: &ch::Proposal,
    round: u64,
    settle: bool,
) -> Result<bool, Fail> {
    use super::champion_governance::{approved, open_vote, Ballot};
    let now = cx.block.time_ms;
    let elector = life.rules.elector;
    if cx.header.principal == elector {
        return Err(Fail::field(0x310a, 1));
    }
    match proposal {
        ch::Proposal::Constitution(c) => {
            if !life.rules.mutable || *c == life.constitution {
                return Err(Fail::field(0x3105, 5));
            }
        }
        ch::Proposal::Mandate(m) => {
            let sequence = match mandate(s, id)? {
                None => 0,
                Some((version, old)) => {
                    check_mandate_version(version, &old, life)?;
                    old.sequence
                }
            };
            if !grants_to(m, &life.rules)
                || !within_limits(m, &life.rules)
                || sequence.checked_add(1) != Some(m.sequence)
                || (m.expires == 0 && sequence == 0)
                || (m.expires != 0 && m.expires <= now)
            {
                return Err(Fail::field(0x311d, 5));
            }
        }
    }
    let digest = proposal.digest(&cx.params.network_id, id, life.version, round);
    if !settle {
        if now / DAY_MS != round {
            return Err(Fail::field(0x3120, 4));
        }
        let closes = now.checked_add(DAY_MS).ok_or_else(|| Fail::field(0x3120, 4))?;
        let expires = closes.checked_add(DAY_MS).ok_or_else(|| Fail::field(0x3120, 4))?;
        open_vote(
            s,
            &Ballot {
                champion: *id,
                digest,
                opens: now,
                closes,
                expires,
                mode: 2,
                quorum_bps: 10000,
                candidates: vec![],
                voters: vec![(elector, 1)],
                recused: vec![],
            },
        )?;
        return Ok(false);
    }
    if !approved(s, id, &digest, now)? {
        return Err(Fail::field(
            match proposal {
                ch::Proposal::Constitution(_) => 0x3107,
                ch::Proposal::Mandate(_) => 0x311d,
            },
            3,
        ));
    }
    if let ch::Proposal::Mandate(m) = proposal {
        let mut b = life.version.to_be_bytes().to_vec();
        b.extend(m.bytes());
        save(s, &key(MANDATES, id, &[]), &b)?;
        return Ok(false);
    }
    Ok(true)
}
const SETTLED: u16 = 0xe155;
const SPEND: u16 = 0xe156;
const LATEST: u16 = 0xe157;

pub struct Wake {
    pub digest: B32,
    pub leaf: B32,
    pub version: u32,
    pub wake: u64,
    pub index: u16,
}
pub fn latest_wake(s: &dyn StateWrite, id: &B32) -> Result<Option<Wake>, Fail> {
    let Some(bytes) = read(s, &key(LATEST, id, &[]))? else { return Ok(None) };
    let mut b = bytes.as_slice();
    let w = Wake {
        digest: take(&mut b)?,
        leaf: take(&mut b)?,
        version: u32::from_be_bytes(take(&mut b)?),
        wake: u64::from_be_bytes(take(&mut b)?),
        index: u16::from_be_bytes(take(&mut b)?),
    };
    if !b.is_empty() || w.version == 0 || w.digest == [0; 32] {
        return Err(corrupt());
    }
    Ok(Some(w))
}
/// Admission uses the current term only, even when a previous term key
/// can still perform other operations. Check the freeze before the nonce.
pub fn admission<V: chain_state::state::StateView + ?Sized>(
    s: &V,
    h: &chain_tx::header::TxHeader,
    rules: &chain_tx::rules::Rules,
    now: u64,
) -> Result<(), Fail> {
    if !matches!(rules.joint_version(), 19 | 20)
        || h.rule_version != rules.version
        || !rules.champion_keys()
        || !rules.network()
        || h.key_type != 2
        || h.auth_ref == [0; 32]
        || h.key_id == [0; 32]
        || h.fee_mode != 3
        || h.sponsor_ref != [0; 32]
    {
        return Err(Fail::field(0x3121, 0));
    }
    let id = &h.principal;
    if super::champion_governance::frozen_read(s, id, now)? {
        return Err(Fail::field(0x3108, 1));
    }
    let p = typed::get::<Principal, _>(s, &keys::principal(id))?;
    if !p.is_champion() || p.status != Principal::ACTIVE {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    let release = keys::champion_release(id);
    if !records::exists(s, &release)? {
        return Err(Fail::field(codes::NOT_RELEASED, 1));
    }
    let start = typed::get::<typed::ChampionRelease, _>(s, &release)?.time_ms;
    let term = chain_tx::champion_keys::term_of(start, now).ok_or_else(|| Fail::field(codes::TERM_CLOSED, 1))?;
    let tk = typed::get::<typed::ChampionTermKey, _>(s, &keys::champion_term_key(id, term))?;
    if tk.time_ms > now || tk.key_id != h.key_id || tk.grant_id != h.auth_ref {
        return Err(Fail::field(codes::TERM_CLOSED, 1));
    }
    let g = typed::get::<typed::Capability, _>(s, &keys::capability(&h.auth_ref))?;
    if g.grantor != *id
        || g.grantee != h.key_id
        || g.grantee_kind != chain_tx::ops::GRANTEE_KEY
        || g.ops != [ch::ACT]
        || !g.live_at(now)
    {
        return Err(Fail::field(codes::GRANT_INACTIVE, 1));
    }
    let k = typed::get::<typed::SessionKey, _>(s, &keys::session_key(id, &h.key_id))?;
    if k.status != typed::SessionKey::ACTIVE
        || k.key_type != 2
        || k.grant_id != h.auth_ref
        || k.public_key.len() != 32
        || chain_tx::ids::key_id(2, &k.public_key) != h.key_id
    {
        return Err(Fail::field(codes::KEY_REVOKED, 1));
    }
    Ok(())
}
/// An act can only be listed alone in the grant of a released champion's term key.
pub fn grant_check(
    s: &dyn StateWrite,
    id: &B32,
    o: &chain_tx::ops::CapabilityGrant,
    rules: &chain_tx::rules::Rules,
) -> Result<(), Fail> {
    if !o.ops.contains(&ch::ACT) {
        return Ok(());
    }
    let p = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let life = current(s, id)?;
    if !rules.champion_keys()
        || !matches!(rules.joint_version(), 19 | 20)
        || !rules.network()
        || !p.is_champion()
        || p.status != Principal::ACTIVE
        || life.version == 0
        || life.dissolved
        || o.grantee_kind != chain_tx::ops::GRANTEE_KEY
        || o.grantee_key_type != 2
        || o.ops != [ch::ACT]
        || !records::exists(s, &keys::champion_release(id))?
    {
        return Err(Fail::field(codes::OP_NOT_GRANTED, 5));
    }
    Ok(())
}
pub fn memory(s: &dyn StateWrite, id: &B32) -> Result<B32, Fail> {
    let store = typed::get::<typed::ChampionStore, _>(s, &keys::champion_store(id, 0))?;
    if store.version == 0 || store.cid.is_empty() {
        return Err(Fail::field(0x3117, 8));
    }
    Ok(chain_tx::hash::keccak256_parts(&[b"6529/champion/memory/v1", id, &store.version.to_be_bytes(), &store.cid]))
}
fn evidence(s: &dyn StateWrite, who: &B32, idx: u16, cx: &Cx<'_>, digest: &B32, sig: &[u8; 64]) -> Result<B32, Fail> {
    let owner = typed::get::<Principal, _>(s, &keys::principal(who))?;
    let account = address_word(&owner.anchor);
    bonded(s, cx, &account)?;
    let now = cx.block.time_ms;
    let rec = typed::get::<Provider, _>(s, &keys::provider(&account))?;
    let k = typed::get::<typed::ServingKey, _>(s, &keys::serving_key(&account, idx))?;
    let binding = typed::get::<typed::ServingKeyOwner, _>(s, &keys::serving_key_owner(&k.public_key))?;
    if !rec.keys.contains(&idx)
        || binding.provider != account
        || binding.key_index != idx
        || k.active_from > now
        || k.retired_at != 0
        || chain_tx::sig::verify_ed25519(&k.public_key, digest, sig).is_err()
    {
        return Err(Fail::field(0x3112, 0));
    }
    Ok(k.public_key)
}
fn act(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, version: u32, proof: &ch::Proof) -> Result<(), Fail> {
    use super::champion_governance as gov;
    use chain_state::keys::HolderKind;
    let a = &proof.act;
    let now = cx.block.time_ms;
    admission(s, cx.header, &cx.params.rules, now)?;
    let digest = a.digest(&cx.params.network_id, &cx.params.currency_asset, id, version);
    let Signer::SessionKey { grant, .. } = cx.signer else { return Err(Fail::field(0x3121, 0)) };
    if grant.ops != [ch::ACT] {
        return Err(Fail::field(codes::OP_NOT_GRANTED, 0));
    }
    let rec = typed::get::<Champion, _>(s, &keys::champion(id))?;
    if rec.frozen_at(now) || gov::frozen(s, id, now)? {
        return Err(Fail::field(0x3108, 1));
    }
    let life = current(s, id)?;
    if life.dissolved || life.version == 0 || rec.paused != 0 {
        return Err(Fail::field(0x3109, 1));
    }
    if cx.params.rules.joint_19()
        && (gov::barred_for(s, id, &a.runner)? || (a.auditor != [0; 32] && gov::barred_for(s, id, &a.auditor)?))
    {
        return Err(Fail::field(0x311c, 1));
    }
    if gov::paused(s, id, a.kind, now)? {
        return Err(Fail::field(0x3124, 5));
    }
    if life.charter != rec.charter_hash {
        return Err(corrupt());
    }
    if version != life.version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if a.wake != now / DAY_MS || now >= a.expires || a.expires > cx.header.expires_at {
        return Err(Fail::field(0x3120, 3));
    }
    if a.leaf != memory(s, id)? {
        return Err(Fail::field(0x3117, 8));
    }
    let settled = key(SETTLED, id, &[a.wake.to_be_bytes().as_slice(), &a.index.to_be_bytes()].concat());
    if read(s, &settled)?.is_some() {
        return Err(Fail::field(0x3118, 4));
    }
    if let Some(last) = latest_wake(s, id)? {
        if (a.wake, a.index) <= (last.wake, last.index) {
            return Err(Fail::field(0x3118, 4));
        }
    }
    let rules = &life.rules;
    if !matches!(rules.kind, 1 | 4) {
        return Err(Fail::field(0x3114, 5));
    }
    if a.amount > rules.per_act {
        return Err(Fail::field(0x3115, 7));
    }
    let spend = key(SPEND, id, &a.wake.to_be_bytes());
    let spent = read(s, &spend)?.map_or(Ok(0), |b| b.try_into().map(u128::from_be_bytes).map_err(|_| corrupt()))?;
    let total = spent.checked_add(a.amount).filter(|n| *n <= rules.per_day).ok_or_else(|| Fail::field(0x3116, 7))?;
    if a.recipient != rules.recipient {
        return Err(Fail::field(0x3126, 6));
    }
    if a.recipient == a.runner || a.recipient == a.auditor {
        return Err(Fail::field(0x3122, 6));
    }
    if rules.kind == 4 {
        let m = active_mandate(s, id, now)?.ok_or_else(|| Fail::field(0x311d, 12))?;
        if m.sequence != a.mandate || a.recipient != m.recipient || a.amount > m.per_act || total > m.per_day {
            return Err(Fail::field(0x311d, 12));
        }
    } else if a.mandate != 0 {
        return Err(Fail::field(0x311d, 12));
    }
    gov::verify_committee(s, cx, id, &digest, &a.runner, &a.auditor)?;
    if draw(s, id, ch::RUNNER, a.wake, &[0; 32])? != a.runner
        || draw(s, id, ch::WATCHER, a.wake, &a.runner)? != a.auditor
    {
        return Err(Fail::field(0x3111, 9));
    }
    let runner = evidence(s, &a.runner, proof.runner_key, cx, &digest, &proof.runner_sig)?;
    let auditor = evidence(s, &a.auditor, proof.auditor_key, cx, &digest, &proof.auditor_sig)?;
    if runner == auditor {
        return Err(Fail::field(0x310a, 10));
    }
    let sender = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let target = typed::get::<Principal, _>(s, &keys::principal(&a.recipient))?;
    if target.status != Principal::ACTIVE
        || target.kind != Principal::PERSON
        || target.anchor == sender.anchor
        || target.is_champion()
        || crate::money::bound_to(s, &target.anchor)? != Some(a.recipient)
        || crate::money::bound_to(s, &sender.anchor)? != Some(*id)
    {
        return Err(Fail::field(0x3126, 6));
    }
    let from = address_word(&sender.anchor);
    let currency = &cx.params.currency_asset;
    if crate::money::balance(s, HolderKind::Address, &from, currency)? < a.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 7));
    }
    crate::money::debit(s, HolderKind::Address, &from, currency, a.amount)?;
    crate::money::credit_address(s, &target.anchor, a.amount, id, cx.block, cx.params)?;
    gov::track_wake(s, id, &digest, a, now)?;
    save(s, &settled, &digest)?;
    save(s, &spend, &total.to_be_bytes())?;
    let mut b = digest.to_vec();
    b.extend(a.leaf);
    b.extend(version.to_be_bytes());
    b.extend(a.wake.to_be_bytes());
    b.extend(a.index.to_be_bytes());
    save(s, &key(LATEST, id, &[]), &b)
}
pub(crate) mod amendments;
pub(super) mod dissolution;
pub(crate) mod enrol;
#[cfg(test)]
pub(crate) mod mandates;
pub(crate) mod service;
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    ch::check(code, body, cx.header, &cx.params.rules)?;
    let ch::Body { id, version, change } = ch::parse(code, body)?;
    if cx.params.rules.joint_19() {
        if code == ch::DISSOLVE {
            return dissolution::notify(s, cx, &id, version);
        }
        if code == ch::CHARTER && cx.params.rules.runs(code, 1) && cx.params.rules.accepts_op(code, 1) {
            return amendments::apply(s, cx, id, version, change);
        }
        if !ch::registration(&cx.params.rules) || !ch::REGISTRATION.contains(&code) {
            return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
        }
        return enrol::run(s, cx, &id, version, code, change);
    }
    if let Change::Act(proof) = change {
        return act(s, cx, &id, version, &proof);
    }
    apply_wallet_change(s, cx, code, id, version, change)
}

fn apply_wallet_change(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    code: u16,
    id: B32,
    version: u32,
    change: Change,
) -> Result<(), Fail> {
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x3121, 0)) };
    if cx.header.key_id != address_word(address) {
        return Err(Fail::field(codes::KEY_NOT_BOUND, 0));
    }
    let signer = typed::get::<Principal, _>(s, &keys::principal(&cx.header.principal))?;
    if signer.status != Principal::ACTIVE
        || signer.kind != Principal::PERSON
        || signer.anchor != *address
        || signer.is_champion()
    {
        return Err(Fail::field(0x3102, 0));
    }
    let k = keys::champion(&id);
    if !records::exists(s, &k)? {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    let mut rec = typed::get::<Champion, _>(s, &k)?;
    let mut life = current(s, &id)?;
    if life.dissolved || life.version == 0 && code != ch::CHARTER {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    if life.version != 0 && life.charter != rec.charter_hash {
        return Err(corrupt());
    }
    if let Change::Role(enabled) = change {
        if code == ch::RUNNER && enabled {
            provider(s, cx, address)?;
        }
        return role(s, cx, code, &id, version, enabled);
    }
    if version != life.version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if code != ch::DISSOLVE && (rec.founder != cx.header.principal || life.resigned) {
        return Err(Fail::field(codes::NOT_FOUNDER, 1));
    }
    match change {
        Change::Charter(c) => {
            amend(&life, &rec, &c)?;
            rec.charter_hash = c.commitment();
            life.rules = *c;
        }
        Change::Proposal { round, settle, proposal } => {
            if !decision(s, cx, &id, &life, &proposal, round, settle)? {
                return Ok(());
            }
            let ch::Proposal::Constitution(c) = *proposal else { return Err(corrupt()) };
            life.rules.constitution = c;
            rec.charter_hash = life.rules.commitment();
        }
        Change::Resign => life.resigned = true,
        Change::Dissolve => {
            if cx.block.time_ms < life.rules.dissolve_at {
                return Err(Fail::field(0x3105, 1));
            }
            life.dissolved = true;
            rec.paused = 1;
        }
        Change::Act(_) | Change::Role(_) => return Err(corrupt()),
    }
    life.version = version.checked_add(1).ok_or_else(|| Fail::field(codes::STALE_VERSION, 2))?;
    let hist = key(HISTORY, &id, &life.version.to_be_bytes());
    if read(s, &hist)?.is_some() {
        return Err(corrupt());
    }
    typed::put(s, &k, &rec)?;
    save(s, &hist, &life.bytes())?;
    save(s, &key(LIFE, &id, &[]), &life.bytes())
}

// This test-only adapter starts after address recovery. It shares the
// charter transition with the local rehearsal. No schedule or transaction
// registry points here.
#[cfg(test)]
mod founder_trial {
    use super::*;
    use crate::{handlers::testkit, params::Params, typed::AddressBinding};
    use chain_tx::{envelope::Admitted, shared::class};

    pub(super) fn apply(s: &mut dyn StateWrite, p: &Params, a: &Admitted, others: &[[u8; 20]]) -> Result<(), Fail> {
        let r = &p.rules;
        let h = &a.tx.header;
        if !ch::registration(r)
            || !r.joint_19()
            || r.network_id != a.tx.network_id
            || h.rule_version != r.version
            || a.tx.op_type != ch::CHARTER
            || a.tx.op_version != 1
            || a.op.code() != ch::CHARTER
            || a.op.version() != 1
            || a.op.to_value() != a.tx.body
            || a.policy_class() != Some(class::POLICY)
        {
            return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
        }
        ch::check(ch::CHARTER, &a.tx.body, h, r)?;
        let ch::Body { id, version, change } = ch::parse(ch::CHARTER, &a.tx.body)?;
        if !matches!(&change, Change::Charter(_)) {
            return Err(corrupt());
        }
        let signer = crate::signer::resolve_signed_in(&*s, r, a, testkit::BLOCK.time_ms, others)?;
        let Signer::Wallet { address } = &signer else { return Err(Fail::field(codes::WALLET_ONLY_OP, 0)) };
        let founder = &h.principal;
        for wallet in std::iter::once(address).chain(others.iter()) {
            // This fixture has no contract approvals or nested wallet proof.
            // Refuse those paths instead of treating the address as authority.
            if typed::get::<AddressBinding, _>(&*s, &keys::address_binding(wallet))?.principal_id != *founder
                || records::exists(&*s, &crate::wallet::key(wallet))?
                || crate::approvals::key_refused(&*s, r, wallet)?
            {
                return Err(Fail::field(codes::KEY_NOT_BOUND, 0));
            }
        }
        let target = typed::get::<Principal, _>(&*s, &keys::principal(&id))?;
        if !target.is_champion() || target.kind != Principal::PERSON || target.status != Principal::ACTIVE {
            return Err(Fail::field(codes::TARGET_INACTIVE, 1));
        }
        if typed::get::<Champion, _>(&*s, &keys::champion(&id))?.founder != *founder
            || !typed::get::<Principal, _>(&*s, &keys::principal(founder))?.is_founder()
        {
            return Err(Fail::field(codes::NOT_FOUNDER, 1));
        }
        enrol::require_founder(s, &id, founder)?;
        let life = current(s, &id)?;
        if life.version != 0 && read(s, &key(HISTORY, &id, &life.version.to_be_bytes()))? != Some(life.bytes()) {
            return Err(corrupt());
        }
        let cx = Cx { cosigners: others, ..testkit::cx(h, &signer, p) };
        apply_wallet_change(s, &cx, ch::CHARTER, id, version, change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::{code_of, cx, BLOCK},
        params::Params,
    };
    use chain_state::State;
    use chain_tx::{header::TxHeader, rules::Rules};
    use Value::{Bool, Struct, Uint};
    const ID: B32 = [1; 32];
    const F: B32 = [2; 32];
    const OTHER: B32 = [7; 32];
    fn charter(version: u128) -> Value {
        Struct(vec![
            Value::b32(&ID),
            Uint(version),
            Value::b32(&[3; 32]),
            Value::b32(&[4; 32]),
            Uint(4),
            Bool(true),
            Uint(10),
            Uint(10),
            Uint(20),
            Value::b32(&[5; 32]),
            Uint(1_800_000_000_010),
            Value::b32(&[6; 32]),
            Value::b32(&OTHER),
        ])
    }
    fn change(version: u128) -> Value {
        Struct(vec![Value::b32(&ID), Uint(version)])
    }
    fn state() -> State {
        let mut s = State::new();
        for id in [F, OTHER] {
            typed::put(
                &mut s,
                &keys::principal(&id),
                &Principal {
                    kind: Principal::PERSON,
                    status: Principal::ACTIVE,
                    anchor: [id[0]; 20],
                    wallets: 1,
                    ..Principal::default()
                },
            )
            .unwrap();
        }
        let Change::Charter(c) = ch::parse(ch::CHARTER, &charter(0)).unwrap().change else { unreachable!() };
        assert_eq!(c.bytes().len(), 204);
        let hash = c.commitment();
        assert_eq!(
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "43f6f8f58a7c7ab4725961fcb97ac07fd6d3c0cb2fa45bffe41798ac5dda0dca"
        );
        typed::put(
            &mut s,
            &keys::champion(&ID),
            &Champion { founder: F, charter_hash: hash, daily_out_cap: 30, ..Champion::default() },
        )
        .unwrap();
        s
    }
    fn execute(s: &mut State, signer: B32, op: u16, value: &Value, dt: u64) -> Result<(), Fail> {
        let h = TxHeader {
            rule_version: 19,
            fee_mode: 3,
            key_type: 1,
            principal: signer,
            key_id: address_word(&[signer[0]; 20]),
            ..TxHeader::default()
        };
        let p = Params::new(Rules::rule19_preview([8; 32]));
        let w = Signer::Wallet { address: [signer[0]; 20] };
        let block = crate::params::Block { height: 10, time_ms: BLOCK.time_ms + dt };
        run(s, &Cx { block: &block, ..cx(&h, &w, &p) }, op, value)
    }
    mod amendment_evidence {
        use super::*;

        fn replace(mut value: Value, field: usize, item: Value) -> Value {
            let Struct(fields) = &mut value else { unreachable!() };
            fields[field] = item;
            value
        }

        fn proposal(version: u128, round: u64, settle: bool, hash: B32) -> Value {
            Struct(vec![Value::b32(&ID), Uint(version), Bool(settle), Uint(round.into()), Value::b32(&hash)])
        }

        fn unchanged(s: &mut State, signer: B32, op: u16, body: &Value, dt: u64, code: u16) {
            let roots = s.roots();
            assert_eq!(code_of(execute(s, signer, op, body, dt)), code);
            assert_eq!(s.roots(), roots);
        }

        fn history(s: &State, version: u32) -> Option<Vec<u8>> {
            read(s, &key(HISTORY, &ID, &version.to_be_bytes())).unwrap()
        }

        fn assert_record(s: &State, version: u32) -> Life {
            let life = current(s, &ID).unwrap();
            let rec = typed::get::<Champion, _>(s, &keys::champion(&ID)).unwrap();
            assert_eq!(life.version, version);
            assert_eq!(rec.founder, F);
            assert_eq!(life.charter, rec.charter_hash);
            assert_eq!(history(s, version), Some(life.bytes()));
            assert_eq!(history(s, version + 1), None);
            life
        }

        mod obligations {
            use super::*;
            use crate::handlers::{champion_governance as gov, network, testkit};
            use chain_tx::network::{FREEZE_APPLY, FREEZE_LIFT};

            fn limit(seq: u32) -> ch::Mandate {
                ch::Mandate {
                    sequence: seq,
                    recipient: [5; 32],
                    per_act: 5,
                    per_day: 10,
                    expires: BLOCK.time_ms + 5 * DAY_MS,
                }
            }

            fn grant(v: u32, day: u64, settle: bool, m: &ch::Mandate) -> Value {
                Struct(vec![
                    Value::b32(&ID),
                    Uint(v.into()),
                    Bool(settle),
                    Uint(day.into()),
                    Uint(m.sequence.into()),
                    Value::b32(&m.recipient),
                    Uint(m.per_act),
                    Uint(m.per_day),
                    Uint(m.expires.into()),
                ])
            }

            // Start with recovered wallet addresses. The extended local rehearsal
            // routes these operations. The network schedule does not.
            mod founder_route {
                use super::*;
                use crate::typed::{AccountPolicy, AddressBinding, PendingPolicy};
                use chain_tx::champions::{ChampionUpdate, UPDATE_CHARTER};
                use chain_tx::ops::Op;
                use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};

                const SECOND: [u8; 20] = [3; 20];
                const DUE: u64 = BLOCK.time_ms + 1;

                fn approvals(required: u8) -> Policy {
                    let one = |i| PolicyNode::new(node::MEMBER, vec![], vec![i]);
                    let rule = |n| vec![one(0), one(1), PolicyNode::new(node::AT_LEAST, vec![0, 1], vec![n])];
                    Policy::from_rules(
                        [[F[0]; 20], SECOND]
                            .iter()
                            .map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) })
                            .collect(),
                        vec![(class::MONEY, rule(1)), (class::POLICY, rule(required))],
                    )
                }

                fn organisation() -> State {
                    let mut s = state();
                    let mut founder = typed::get::<Principal, _>(&s, &keys::principal(&F)).unwrap();
                    founder.wallets = 2;
                    typed::put(&mut s, &keys::principal(&F), &founder).unwrap();
                    for (id, w) in [(F, founder.anchor), (F, SECOND), (OTHER, [OTHER[0]; 20])] {
                        typed::put(
                            &mut s,
                            &keys::address_binding(&w),
                            &AddressBinding { principal_id: id, via: 1, ..Default::default() },
                        )
                        .unwrap();
                    }
                    let pending =
                        PendingPolicy { kind: PendingPolicy::WEAKENING, policy: approvals(1), applies_at_ms: DUE };
                    let policy = approvals(2);
                    let rules = Rules::rule19_devnet([8; 32]);
                    policy.check(&rules).unwrap();
                    pending.policy.check(&rules).unwrap();
                    crate::policy::put(&mut s, &F, &AccountPolicy { policy, pending: Some(pending), seq: 1 }).unwrap();
                    s
                }

                fn send(s: &mut State, who: B32, others: &[[u8; 20]], time_ms: u64, op: &Op) -> Result<(), Fail> {
                    let h = TxHeader {
                        rule_version: 19,
                        fee_mode: 3,
                        principal: who,
                        key_type: 1,
                        key_id: address_word(&[who[0]; 20]),
                        ..TxHeader::default()
                    };
                    let p = Params::new(Rules::rule19_devnet([8; 32]));
                    assert!(p.rules.accepts_op(op.code(), 1));
                    op.check(&h, &p.rules).unwrap();
                    let mut a = crate::handlers::testkit::admitted(&h, op);
                    a.tx.network_id = [8; 32];
                    assert_eq!(a.policy_class(), Some(class::POLICY));
                    let signer = crate::signer::resolve_signed_in(s, &p.rules, &a, time_ms, others)?;
                    let block = crate::params::Block { height: BLOCK.height, time_ms };
                    crate::handlers::run(s, &Cx { block: &block, cosigners: others, ..cx(&h, &signer, &p) }, op)
                }

                mod joint_charter {
                    use super::*;
                    use chain_state::Overlay;
                    use chain_tx::{
                        champions::{PRINCIPAL_CHAMPION, PRINCIPAL_FOUNDER},
                        envelope::Admitted,
                        versions,
                    };

                    fn profile(target: u32) -> Params {
                        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
                        for version in 1..=target {
                            r.version = version;
                            r.define(versions::definition(version).unwrap());
                            if let Some(e) = versions::entry_params(version) {
                                r.apply_params(&e).unwrap();
                            }
                        }
                        if target == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                            r.currency_asset = chain_tx::ids::asset_6529();
                            r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
                            r.issuance_start_day = 20810;
                        }
                        assert!(r.joint_19() && ch::registration(&r));
                        for code in [ch::CHARTER, ch::CONSTITUTION, ch::MANDATE] {
                            if code == ch::CHARTER {
                                assert!(r.runs(code, 1) && r.accepts_op(code, 1));
                            } else {
                                assert!(!r.runs(code, 1) && !r.accepts_op(code, 1));
                            }
                        }
                        Params::new(r)
                    }

                    fn world() -> State {
                        let mut s = organisation();
                        let mut f = typed::get::<Principal, _>(&s, &keys::principal(&F)).unwrap();
                        f.flags |= PRINCIPAL_FOUNDER;
                        typed::put(&mut s, &keys::principal(&F), &f).unwrap();
                        let target = Principal {
                            kind: Principal::PERSON,
                            status: Principal::ACTIVE,
                            anchor: [1; 20],
                            wallets: 1,
                            flags: PRINCIPAL_CHAMPION,
                            ..Principal::default()
                        };
                        typed::put(&mut s, &keys::principal(&ID), &target).unwrap();
                        typed::put(
                            &mut s,
                            &keys::address_binding(&target.anchor),
                            &AddressBinding { principal_id: ID, via: 1, ..Default::default() },
                        )
                        .unwrap();
                        s
                    }

                    fn input(p: &Params, who: B32, code: u16, body: Value) -> Admitted {
                        let h = TxHeader {
                            rule_version: p.rules.version,
                            fee_mode: 3,
                            principal: who,
                            key_type: 1,
                            key_id: address_word(&[who[0]; 20]),
                            ..TxHeader::default()
                        };
                        let mut a = crate::handlers::testkit::admitted(&h, &request(code, body));
                        a.tx.network_id = p.rules.network_id;
                        a
                    }

                    fn submit(s: &mut State, p: &Params, a: &Admitted, others: &[[u8; 20]]) -> Result<(), Fail> {
                        let mut w = Overlay::new(&*s);
                        let result = founder_trial::apply(&mut w, p, a, others);
                        if let Err(f) = result {
                            assert!(w.diff().is_empty());
                            return Err(f);
                        }
                        let version = current(&w, &ID).unwrap().version;
                        let diff = w.into_diff();
                        assert_eq!(diff.len(), 3);
                        for k in [keys::champion(&ID), key(LIFE, &ID, &[]), key(HISTORY, &ID, &version.to_be_bytes())] {
                            assert!(matches!(diff.get(&k), Some(Some(_))));
                        }
                        s.apply(&diff).unwrap();
                        Ok(())
                    }

                    #[test]
                    fn the_bound_founder_can_reveal_and_raise_only_the_post_limit() {
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let p = profile(version);
                            let mut s = world();
                            let reveal = input(&p, F, ch::CHARTER, charter(0));
                            let roots = s.roots();
                            let pair = &[SECOND];
                            assert_eq!(code_of(submit(&mut s, &p, &reveal, &[])), codes::SIGNER_THRESHOLD);
                            let other = input(&p, OTHER, ch::CHARTER, charter(0));
                            assert_eq!(code_of(submit(&mut s, &p, &other, &[])), codes::NOT_FOUNDER);
                            let mismatch = input(&p, F, ch::CHARTER, replace(charter(0), 6, Uint(11)));
                            assert_eq!(code_of(submit(&mut s, &p, &mismatch, pair)), 0x3104);
                            assert_eq!(s.roots(), roots);
                            submit(&mut s, &p, &reveal, pair).unwrap();
                            let old = assert_record(&s, 1);
                            let roots = s.roots();
                            let raise = replace(charter(1), 6, Uint(200));
                            for field in [7, 8] {
                                let amount = if field == 7 { 11 } else { 21 };
                                let body = input(&p, F, ch::CHARTER, replace(raise.clone(), field, Uint(amount)));
                                assert_eq!(code_of(submit(&mut s, &p, &body, pair)), 0x3105);
                            }
                            assert_eq!(s.roots(), roots);
                            let edit = input(&p, F, ch::CHARTER, raise);
                            submit(&mut s, &p, &edit, pair).unwrap();
                            let mut expected = old.rules.clone();
                            expected.post_limit = 200;
                            assert_eq!(assert_record(&s, 2).rules, expected);
                            assert_eq!(history(&s, 1), Some(old.bytes()));
                            let roots = s.roots();
                            assert_eq!(code_of(submit(&mut s, &p, &edit, pair)), codes::STALE_VERSION);
                            assert_eq!(s.roots(), roots);
                        }
                    }

                    #[test]
                    fn changing_the_post_limit_keeps_the_timer_pause_and_daily_spend() {
                        use crate::champions::{check, check_cap, Whose};
                        use crate::handlers::testkit::NO_TDH;
                        let t = BLOCK.time_ms;
                        let who = Whose { champion: ID, wallet: [1; 20], via_wallet: false };
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let p = profile(version);
                            for paused in [0, 1] {
                                let mut s = world();
                                submit(&mut s, &p, &input(&p, F, ch::CHARTER, charter(0)), &[SECOND]).unwrap();
                                let mut prior = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                                prior.out_day = chain_tx::champions::utc_day(t);
                                prior.out_today = 29;
                                prior.paused = paused;
                                prior.frozen_since_ms = t - DAY_MS;
                                prior.clear_at_ms = t + 1;
                                typed::put(&mut s, &keys::champion(&ID), &prior).unwrap();
                                for (v, limit) in [(1, 200), (2, 5)] {
                                    let edit = input(&p, F, ch::CHARTER, replace(charter(v), 6, Uint(limit)));
                                    submit(&mut s, &p, &edit, &[SECOND]).unwrap();
                                    let life = assert_record(&s, v as u32 + 1);
                                    assert_eq!(u128::from(life.rules.post_limit), limit);
                                    let rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                                    prior.charter_hash = life.charter;
                                    assert_eq!(rec, prior);
                                    assert_eq!(
                                        code_of(check(&s, &NO_TDH, &who, t).map(|_| ())),
                                        codes::CHAMPION_FROZEN
                                    );
                                    let at_clear = check(&s, &NO_TDH, &who, t + 1);
                                    if paused == 1 {
                                        assert_eq!(code_of(at_clear.map(|_| ())), codes::CHAMPION_PAUSED);
                                    } else {
                                        assert_eq!(at_clear.unwrap(), prior);
                                    }
                                    check_cap(&rec, 1, t).unwrap();
                                    assert_eq!(code_of(check_cap(&rec, 2, t)), codes::DAILY_OUT);
                                    assert_eq!(mandate(&s, &ID).unwrap(), None);
                                }
                            }
                        }
                    }

                    #[test]
                    fn historical_founder_id_alone_never_authorizes_a_change() {
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let p = profile(version);
                            let mut s = world();
                            let pair = &[SECOND];
                            submit(&mut s, &p, &input(&p, F, ch::CHARTER, charter(0)), pair).unwrap();
                            let edit = input(&p, F, ch::CHARTER, replace(charter(1), 8, Uint(19)));
                            let mut inconsistent = s.copy_full();
                            save(&mut inconsistent, &key(HISTORY, &ID, &1u32.to_be_bytes()), &[1]).unwrap();
                            let roots = inconsistent.roots();
                            assert_eq!(submit(&mut inconsistent, &p, &edit, pair), Err(corrupt()));
                            assert_eq!(inconsistent.roots(), roots);
                            let resignation = input(&p, F, ch::RESIGN, change(0));
                            let h = &resignation.tx.header;
                            let signer =
                                crate::signer::resolve_signed_in(&s, &p.rules, &resignation, BLOCK.time_ms, pair)
                                    .unwrap();
                            let context = Cx { cosigners: pair, ..cx(h, &signer, &p) };
                            crate::handlers::run(&mut s, &context, &resignation.op).unwrap();
                            let roots = s.roots();
                            assert_eq!(code_of(submit(&mut s, &p, &edit, pair)), codes::NOT_FOUNDER);
                            assert_eq!(s.roots(), roots);
                        }
                    }

                    mod text_edits {
                        use super::*;
                        use amendments::text as edit;
                        fn fixture(p: &Params, mutable: bool, allowed: bool) -> (State, Value) {
                            let mut s = world();
                            let id = |i| Value::b32(&[i; 32]);
                            let body = Struct(vec![
                                Value::b32(&ID),
                                Uint(1),
                                Uint(0),
                                Bool(allowed),
                                id(61),
                                id(62),
                                id(6),
                                Uint(1_800_000_000_010),
                                id(63),
                                id(64),
                                id(65),
                                id(65),
                                id(66),
                                id(67),
                            ]);
                            let hash = edit::original(&body);
                            let reveal = replace(replace(charter(0), 3, Value::b32(&hash)), 5, Bool(mutable));
                            let Change::Charter(c) = ch::parse(ch::CHARTER, &reveal).unwrap().change else {
                                unreachable!()
                            };
                            let mut rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                            rec.charter_hash = c.commitment();
                            typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
                            amendments::capture(&mut s, &ID, &rec).unwrap();
                            edit_limits(&mut s, p, &input(p, F, ch::CHARTER, reveal), &[SECOND]).unwrap();
                            (s, replace(body, 13, Value::b32(&rec.charter_hash)))
                        }

                        fn envelope(p: &Params, who: B32, body: Value) -> Admitted {
                            let mut a = input(p, who, ch::CONSTITUTION, body);
                            a.tx.op_version = ch::TEXT_AMEND_VERSION;
                            assert_eq!(a.op.version(), 2);
                            a
                        }
                        fn send(s: &mut State, p: &Params, a: &Admitted, others: &[[u8; 20]]) -> Result<(), Fail> {
                            let mut w = Overlay::new(&*s);
                            if let Err(f) = edit::apply(&mut w, p, a, others, BLOCK.time_ms) {
                                assert!(w.diff().is_empty());
                                return Err(f);
                            }
                            let diff = w.into_diff();
                            assert_eq!(diff.len(), 2);
                            for (k, v) in &diff {
                                assert!(k.starts_with(&key(0xe15a, &ID, &[])));
                                assert_eq!(v.as_ref().unwrap().len(), 104);
                            }
                            s.apply(&diff).unwrap();
                            Ok(())
                        }
                        #[test]
                        fn text_at_last_u32_and_wallet_fallback_are_exact() {
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(version);
                                let (mut s, body) = fixture(&p, true, true);
                                let a = envelope(&p, F, body.clone());
                                let roots = s.roots();
                                let reveal = input(&p, F, ch::CHARTER, charter(0));
                                for tx in [&a, &reveal] {
                                    for (held, payer) in [(10, None), (9, Some([F[0]; 20])), (0, Some([F[0]; 20]))] {
                                        assert_eq!(
                                            crate::fees::wallet_payer(
                                                &s,
                                                &p.rules,
                                                &tx.tx.header,
                                                &tx.op,
                                                held,
                                                10,
                                                BLOCK.time_ms,
                                                &|| None
                                            )
                                            .unwrap(),
                                            payer
                                        );
                                    }
                                }
                                assert_eq!(s.roots(), roots);
                                routed(&mut s, &p, &a, &[SECOND], 0).unwrap();
                                let head = key(0xe15a, &ID, &[]);
                                let mut row = read(&s, &head).unwrap().unwrap();
                                let n = u32::MAX - 1;
                                row[..4].copy_from_slice(&n.to_be_bytes());
                                save(&mut s, &head, &row).unwrap();
                                save(&mut s, &key(0xe15a, &ID, &n.to_be_bytes()), &row).unwrap();
                                let value = replace(
                                    replace(replace(body.clone(), 2, Uint(n.into())), 11, Value::b32(&[66; 32])),
                                    12,
                                    Value::b32(&[65; 32]),
                                );
                                routed(&mut s, &p, &envelope(&p, F, value), &[SECOND], n).unwrap();
                                let roots = s.roots();
                                let over = replace(body, 2, Uint(u32::MAX.into()));
                                assert_eq!(
                                    code_of(routed(&mut s, &p, &envelope(&p, F, over), &[SECOND], u32::MAX)),
                                    0x3107
                                );
                                assert_eq!(s.roots(), roots);
                            }
                        }
                        fn routed(
                            s: &mut State,
                            p: &Params,
                            a: &Admitted,
                            others: &[[u8; 20]],
                            revision: u32,
                        ) -> Result<(), Fail> {
                            let h = &a.tx.header;
                            a.op.check(h, &p.rules)?;
                            let signer = crate::signer::resolve_signed_in(&*s, &p.rules, a, BLOCK.time_ms, others)?;
                            let context = Cx { cosigners: others, ..cx(h, &signer, p) };
                            let reads = amendments::Reads(&*s, Default::default());
                            let mut w = Overlay::new(&reads);
                            let result = crate::handlers::run(&mut w, &context, &a.op);
                            let diff = w.into_diff();
                            let wallets = 1 + others.len();
                            let n = reads.1.get();
                            assert!(n <= 15 + 3 * wallets && n <= 63);
                            if let Err(f) = result {
                                assert!(diff.is_empty());
                                return Err(f);
                            }
                            let fixed = if revision == 0 { 14 } else { 15 };
                            assert_eq!(n, fixed + wallets * (2 + usize::from(p.rules.eth_approvals())));
                            let head = key(0xe15a, &ID, &[]);
                            let event = key(0xe15a, &ID, &(revision + 1).to_be_bytes());
                            assert_eq!(diff.len(), 2);
                            let current = diff.get(&head).unwrap().as_ref().unwrap();
                            assert_eq!(current.len(), 104);
                            assert_eq!(current, diff.get(&event).unwrap().as_ref().unwrap());
                            let growth: usize = diff
                                .iter()
                                .filter(|(k, _)| chain_state::state::StateView::get(&*s, k).unwrap().is_none())
                                .map(|(k, v)| k.len() + 64 + v.as_ref().unwrap().len())
                                .sum();
                            assert_eq!(growth, if revision == 0 { 408 } else { 206 });
                            s.apply(&diff).unwrap();
                            Ok(())
                        }

                        #[test]
                        fn selected_text_round_trip_consumes_the_revision_even_when_the_words_return() {
                            use chain_tx::envelope::SignedTx;
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(version);
                                let (mut s, body) = fixture(&p, true, true);
                                let pair = &[SECOND];
                                let a = envelope(&p, F, body.clone());
                                let prior = assert_record(&s, 1);
                                let roots = s.roots();
                                assert_eq!(a.tx.primary_type(), Some("ConstitutionAmend2"));
                                let bytes = a.tx.encode().unwrap();
                                assert_eq!(SignedTx::decode_admitted(&bytes, &p.rules).unwrap(), a.tx);
                                assert_eq!(chain_tx::work::operation_base(&a.op, &p.rules), Some(483_100));
                                assert_eq!(chain_tx::work::admission_op_work(&a.op, &p.rules), Some(483_100));
                                use chain_tx::work;
                                assert_eq!(work::handler_bound_bytes_under(&a.op, &p.rules), 408);
                                let base = 483_100
                                    + work::signatures_work(&a.tx.signatures).unwrap()
                                    + (236 + 408) * u64::from(p.rules.state_ru_per_byte);
                                for policy in [false, true] {
                                    let extra = if policy { work::POLICY_READ_MAX } else { 0 };
                                    assert_eq!(
                                        work::admission_bound(&a.op, &a.tx.signatures, &p.rules, policy),
                                        Some(base + extra)
                                    );
                                }
                                for absent in [(ch::CONSTITUTION, 2), (ch::CHARTER, 1)] {
                                    let mut r = p.rules.clone();
                                    r.ops.retain(|pair| *pair != absent);
                                    assert!(!ch::text_enabled(&r));
                                    assert!(a.op.check(&a.tx.header, &r).is_err());
                                    assert_eq!(chain_tx::work::operation_base(&a.op, &r), None);
                                }
                                for form in [0, 1, 3, u16::MAX] {
                                    let mut tx = a.tx.clone();
                                    tx.op_version = form;
                                    assert!(tx.encode().is_err());
                                }
                                for field in 0..6 {
                                    let mut h = a.tx.header.clone();
                                    match field {
                                        0 => h.fee_mode = 0,
                                        1 => h.auth_ref = ID,
                                        2 => h.sponsor_ref = ID,
                                        3 => h.key_type = 2,
                                        4 => h.principal = [0; 32],
                                        _ => h.rule_version = 18,
                                    }
                                    assert!(a.op.check(&h, &p.rules).is_err());
                                }
                                assert_eq!(code_of(routed(&mut s, &p, &a, &[], 0)), codes::SIGNER_THRESHOLD);
                                assert_eq!(s.roots(), roots);
                                routed(&mut s, &p, &a, pair, 0).unwrap();
                                let event = |i: u32| key(0xe15a, &ID, &i.to_be_bytes());
                                let first = read(&s, &event(1)).unwrap().unwrap();
                                let undo = replace(
                                    replace(replace(body.clone(), 2, Uint(1)), 11, Value::b32(&[66; 32])),
                                    12,
                                    Value::b32(&[65; 32]),
                                );
                                let undo = envelope(&p, F, undo);
                                let mut blocked = s.copy_full();
                                save(&mut blocked, &event(2), &first).unwrap();
                                let at_block = blocked.roots();
                                assert!(routed(&mut blocked, &p, &undo, pair, 1).is_err());
                                assert_eq!(blocked.roots(), at_block);
                                routed(&mut s, &p, &undo, pair, 1).unwrap();
                                let second = read(&s, &event(2)).unwrap().unwrap();
                                assert_eq!(&second[36..68], &[65; 32]);
                                let restored = s.roots();
                                assert!(routed(&mut s, &p, &a, pair, 0).is_err());
                                assert_eq!(s.roots(), restored);
                                let again = envelope(&p, F, replace(body, 2, Uint(2)));
                                routed(&mut s, &p, &again, pair, 2).unwrap();
                                let third = read(&s, &event(3)).unwrap().unwrap();
                                assert_eq!(&third[..4], &3u32.to_be_bytes());
                                assert_eq!(&third[4..], &first[4..]);
                                assert_eq!(read(&s, &event(1)).unwrap(), Some(first));
                                assert_eq!(read(&s, &event(2)).unwrap(), Some(second));
                                assert_eq!(assert_record(&s, 1), prior);
                                assert_eq!(amendments::mandate_version(&s, &ID).unwrap(), 1);
                            }
                        }

                        #[test]
                        fn post_limit_edit_invalidates_the_old_version_without_releasing_a_spend() {
                            use crate::champions::{check, check_cap, Whose};
                            use crate::handlers::testkit::NO_TDH;
                            let t = BLOCK.time_ms;
                            let who = Whose { champion: ID, wallet: [1; 20], via_wallet: false };
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(version);
                                let (mut s, body) = fixture(&p, true, true);
                                let pair = &[SECOND];
                                let stale = envelope(&p, F, body.clone());
                                let first = assert_record(&s, 1);
                                let change =
                                    replace(replace(charter(1), 3, Value::b32(&first.constitution)), 6, Uint(8));
                                let request = input(&p, F, ch::CHARTER, change);
                                let h = &request.tx.header;
                                request.op.check(h, &p.rules).unwrap();
                                let signer = crate::signer::resolve_signed_in(&s, &p.rules, &request, t, pair).unwrap();
                                let mut w = Overlay::new(&s);
                                let context = Cx { cosigners: pair, ..cx(h, &signer, &p) };
                                crate::handlers::run(&mut w, &context, &request.op).unwrap();
                                let changes = w.into_diff();
                                assert_eq!(changes.len(), 4);
                                s.apply(&changes).unwrap();
                                let amended = assert_record(&s, 2);
                                assert_eq!(amended.rules.post_limit, 8);
                                let mut rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                                rec.paused = 1;
                                rec.frozen_since_ms = t - DAY_MS;
                                rec.clear_at_ms = t + 1;
                                rec.out_day = chain_tx::champions::utc_day(t);
                                rec.out_today = 29;
                                typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
                                let roots = s.roots();
                                assert!(routed(&mut s, &p, &stale, pair, 0).is_err());
                                assert_eq!(s.roots(), roots);
                                let valid = envelope(&p, F, replace(body, 1, Uint(2)));
                                routed(&mut s, &p, &valid, pair, 0).unwrap();
                                assert_eq!(assert_record(&s, 2), amended);
                                assert_eq!(amendments::mandate_version(&s, &ID).unwrap(), 1);
                                let after = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                                assert_eq!(after, rec);
                                assert_eq!(code_of(check(&s, &NO_TDH, &who, t).map(|_| ())), codes::CHAMPION_FROZEN);
                                assert_eq!(
                                    code_of(check(&s, &NO_TDH, &who, t + 1).map(|_| ())),
                                    codes::CHAMPION_PAUSED
                                );
                                check_cap(&after, 1, t).unwrap();
                                assert_eq!(code_of(check_cap(&after, 2, t)), codes::DAILY_OUT);
                            }
                        }

                        fn direct_reveal(p: &Params, kind: u128, document: B32) -> (State, Value) {
                            let mut s = world();
                            let reveal = replace(replace(charter(0), 2, Value::b32(&document)), 4, Uint(kind));
                            let Change::Charter(c) = ch::parse(ch::CHARTER, &reveal).unwrap().change else {
                                unreachable!()
                            };
                            let mut rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                            rec.charter_hash = c.commitment();
                            typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
                            amendments::capture(&mut s, &ID, &rec).unwrap();
                            edit_limits(&mut s, p, &input(p, F, ch::CHARTER, reveal.clone()), &[SECOND]).unwrap();
                            (s, reveal)
                        }

                        #[test]
                        fn voted_document_committed_at_birth_survives_only_limit_amendments() {
                            use crate::handlers::champion_lifecycle::vote_terms::Terms;
                            use amendments::{direct_none, payment_terms};
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(version);
                                let (network, asset, payee) = (p.network_id, p.currency_asset, [5; 32]);
                                for mode in 1..=3 {
                                    let voted = Terms::registered([42; 32], 2, mode, None, None, true, true).unwrap();
                                    let document = voted.document(&network, &F, &asset, &payee, 10, 20).unwrap();
                                    let (mut s, reveal) = direct_reveal(&p, 1, document);
                                    let first = s.roots();
                                    let (protected, founder, life) = payment_terms(&s, &ID).unwrap();
                                    assert_eq!((protected, founder, life.version), (1, F, 1));
                                    assert_eq!(life.rules.document, document);
                                    assert_eq!(life.rules.recipient, payee);
                                    assert!(direct_none((&s, &s), &ID, &network, 1, &asset, &payee, 10).is_err());
                                    let changed = Terms { version: voted.version + 1, ..voted };
                                    let different = changed.document(&network, &F, &asset, &payee, 10, 20).unwrap();
                                    let edited =
                                        replace(replace(reveal.clone(), 1, Uint(1)), 2, Value::b32(&different));
                                    assert!(
                                        edit_limits(&mut s, &p, &input(&p, F, ch::CHARTER, edited), &[SECOND]).is_err()
                                    );
                                    assert_eq!(s.roots(), first);
                                    let reduced = replace(replace(reveal, 1, Uint(1)), 6, Uint(8));
                                    edit_limits(&mut s, &p, &input(&p, F, ch::CHARTER, reduced), &[SECOND]).unwrap();
                                    let second = s.roots();
                                    assert_ne!(first, second);
                                    let (protected, founder, life) = payment_terms(&s, &ID).unwrap();
                                    assert_eq!((protected, founder, life.version), (1, F, 2));
                                    assert_eq!(life.rules.document, document);
                                    assert!(direct_none((&s, &s), &ID, &network, 2, &asset, &payee, 10).is_err());
                                    assert_eq!(s.roots(), second);
                                }
                            }
                        }

                        #[test]
                        fn direct_none_requires_bound_payment_document_and_two_snapshots() {
                            use crate::handlers::champion_governance::decisions::actions::direct_document;
                            use amendments::{direct_none, Reads};
                            let (network, asset, payee) = ([8; 32], [9; 32], [5; 32]);
                            let hash = direct_document(&network, &F, &asset, &payee, 10, 20).unwrap();
                            for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(v);
                                let (s, reveal) = direct_reveal(&p, 1, hash);
                                let roots = s.roots();
                                for amount in [1, 10] {
                                    let a = Reads(&s, Default::default());
                                    let b = Reads(&s, Default::default());
                                    direct_none((&a, &b), &ID, &network, 1, &asset, &payee, amount).unwrap();
                                    assert_eq!((a.1.get(), b.1.get()), (7, 7));
                                }
                                for (net, rev, currency, to, quantity) in [
                                    (7, 1, 9, 5, 1),
                                    (8, 0, 9, 5, 1),
                                    (8, 2, 9, 5, 1),
                                    (8, 1, 7, 5, 1),
                                    (8, 1, 9, 7, 1),
                                    (8, 1, 9, 5, 0),
                                    (8, 1, 9, 5, 11),
                                ] {
                                    assert!(direct_none(
                                        (&s, &s),
                                        &ID,
                                        &[net; 32],
                                        rev,
                                        &[currency; 32],
                                        &[to; 32],
                                        quantity
                                    )
                                    .is_err());
                                }
                                let check = |a: &State, b: &State, rev| {
                                    direct_none((a, b), &ID, &network, rev, &asset, &payee, 1)
                                };
                                for (kind, doc) in [
                                    (4, hash),
                                    (1, [3; 32]),
                                    (1, direct_document(&network, &OTHER, &asset, &payee, 10, 20).unwrap()),
                                    (1, direct_document(&network, &F, &asset, &payee, 9, 20).unwrap()),
                                    (1, direct_document(&network, &F, &asset, &payee, 10, 21).unwrap()),
                                ] {
                                    let (bad, _) = direct_reveal(&p, kind, doc);
                                    let bad_roots = bad.roots();
                                    assert!(check(&bad, &bad, 1).is_err());
                                    assert_eq!(bad.roots(), bad_roots);
                                }
                                let mut altered = s.copy_full();
                                let k = key(0xe159, &ID, &[]);
                                let mut receipt = read(&s, &k).unwrap().unwrap();
                                receipt[32] ^= 1;
                                save(&mut altered, &k, &receipt).unwrap();
                                assert!(check(&altered, &s, 1).is_err());
                                assert!(check(&s, &altered, 1).is_err());
                                let mut later = s.copy_full();
                                let body = replace(replace(reveal, 1, Uint(1)), 6, Uint(8));
                                edit_limits(&mut later, &p, &input(&p, F, ch::CHARTER, body), &[SECOND]).unwrap();
                                let changed = later.roots();
                                assert!(check(&s, &later, 1).is_err());
                                assert!(check(&s, &later, 2).is_err());
                                assert!(check(&later, &later, 1).is_err());
                                check(&later, &later, 2).unwrap();
                                assert_eq!(later.roots(), changed);
                                assert_eq!(s.roots(), roots);
                            }
                        }

                        #[test]
                        fn payment_view_requires_original_receipt() {
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let (mut s, _) = fixture(&profile(version), true, true);
                                let roots = s.roots();
                                let reads = amendments::Reads(&s, Default::default());
                                let (n, owner, life) = amendments::payment_terms(&reads, &ID).unwrap();
                                assert_eq!(reads.1.get(), 7);
                                assert_eq!((n, owner, life), (1, F, assert_record(&s, 1)));
                                assert_eq!(s.roots(), roots);
                                let k = key(0xe159, &ID, &[]);
                                let original = read(&s, &k).unwrap().unwrap();
                                for at in [0, 32, 64] {
                                    let mut row = original.clone();
                                    if at == 64 {
                                        row[64..].fill(0);
                                    } else {
                                        row[at] ^= 1;
                                    }
                                    save(&mut s, &k, &row).unwrap();
                                    let roots = s.roots();
                                    assert!(amendments::payment_terms(&s, &ID).is_err());
                                    assert_eq!(s.roots(), roots);
                                }
                            }
                        }

                        #[test]
                        fn only_editable_text_moves_and_a_saved_approval_cannot_be_replayed() {
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(version);
                                let (mut s, body) = fixture(&p, true, true);
                                let before = assert_record(&s, 1);
                                let anchor = amendments::creation_commitment(&s, &ID).unwrap();
                                let a = envelope(&p, F, body.clone());
                                let pair = &[SECOND];
                                let roots = s.roots();
                                assert_eq!(code_of(send(&mut s, &p, &a, &[])), codes::SIGNER_THRESHOLD);
                                assert!(send(&mut s, &p, &envelope(&p, OTHER, body.clone()), &[]).is_err());
                                assert_eq!(s.roots(), roots);
                                send(&mut s, &p, &a, pair).unwrap();
                                let first = read(&s, &key(0xe15a, &ID, &1u32.to_be_bytes())).unwrap().unwrap();
                                assert_eq!(&first[36..68], &[66; 32]);
                                let next = replace(
                                    replace(replace(body.clone(), 2, Uint(1)), 11, Value::b32(&[66; 32])),
                                    12,
                                    Value::b32(&[65; 32]),
                                );
                                let next = envelope(&p, F, next);
                                let mut broken = s.copy_full();
                                save(&mut broken, &key(0xe15a, &ID, &1u32.to_be_bytes()), &[1]).unwrap();
                                assert!(send(&mut broken, &p, &next, pair).is_err());
                                send(&mut s, &p, &next, pair).unwrap();
                                assert_eq!(read(&s, &key(0xe15a, &ID, &1u32.to_be_bytes())).unwrap(), Some(first));
                                let roots = s.roots();
                                assert!(send(&mut s, &p, &a, pair).is_err());
                                assert_eq!(s.roots(), roots);
                                assert_eq!(assert_record(&s, 1), before);
                                assert_eq!(amendments::creation_commitment(&s, &ID).unwrap(), anchor);
                                assert_eq!(amendments::mandate_version(&s, &ID).unwrap(), 1);
                            }
                        }
                        #[test]
                        fn consent_does_not_allow_locked_terms_or_a_frozen_constitution_to_move() {
                            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                                let p = profile(version);
                                let pair = &[SECOND];
                                let (mut s, body) = fixture(&p, true, true);
                                let roots = s.roots();
                                for i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] {
                                    let item = match i {
                                        1 | 2 | 7 => Uint(9),
                                        3 => Bool(false),
                                        12 => Value::b32(&[65; 32]),
                                        _ => Value::b32(&[93; 32]),
                                    };
                                    let a = envelope(&p, F, replace(body.clone(), i, item));
                                    assert!(send(&mut s, &p, &a, pair).is_err());
                                    assert_eq!(s.roots(), roots);
                                }
                                for (change, allow) in [(true, false), (false, true), (false, false)] {
                                    let (mut s, value) = fixture(&p, change, allow);
                                    let roots = s.roots();
                                    for permission in [true, false] {
                                        let a = envelope(&p, F, replace(value.clone(), 3, Bool(permission)));
                                        assert!(send(&mut s, &p, &a, pair).is_err());
                                        assert_eq!(s.roots(), roots);
                                    }
                                }
                                let resignation = input(&p, F, ch::RESIGN, change(0));
                                let signer =
                                    crate::signer::resolve_signed_in(&s, &p.rules, &resignation, BLOCK.time_ms, pair)
                                        .unwrap();
                                let context = Cx { cosigners: pair, ..cx(&resignation.tx.header, &signer, &p) };
                                crate::handlers::run(&mut s, &context, &resignation.op).unwrap();
                                assert_eq!(code_of(send(&mut s, &p, &envelope(&p, F, body), pair)), codes::NOT_FOUNDER);
                            }
                        }
                        #[test]
                        fn an_earlier_ballot_or_the_wrong_adjacent_body_is_never_text_authority() {
                            let p = profile(19);
                            let (mut s, body) = fixture(&p, true, true);
                            let roots = s.roots();
                            let mut wrong = envelope(&p, F, body.clone());
                            wrong.tx.op_version = 1;
                            assert!(send(&mut s, &p, &wrong, &[SECOND]).is_err());
                            let old = proposal(1, 0, false, [9; 32]);
                            for value in [
                                old,
                                replace(body.clone(), 3, Uint(1)),
                                replace(body.clone(), 1, Uint(1u128 << 32)),
                                replace(body.clone(), 7, Uint(1u128 << 64)),
                            ] {
                                let mut a = input(&p, F, ch::CONSTITUTION, value);
                                assert_eq!(a.op.version(), 1);
                                a.tx.op_version = 2;
                                assert!(send(&mut s, &p, &a, &[SECOND]).is_err());
                            }
                            let Struct(fields) = body.clone() else { unreachable!() };
                            for n in [13, 15] {
                                let mut v = fields.clone();
                                v.resize(n, Uint(1));
                                assert_eq!(request(ch::CONSTITUTION, Struct(v)).version(), 1);
                            }
                            for other in [ch::CHARTER, ch::MANDATE] {
                                assert_eq!(request(other, body.clone()).version(), 1);
                            }
                            assert_eq!(s.roots(), roots);
                        }
                    }

                    fn edit_limits(s: &mut State, p: &Params, a: &Admitted, others: &[[u8; 20]]) -> Result<(), Fail> {
                        let signer = crate::signer::resolve_signed_in(&*s, &p.rules, a, BLOCK.time_ms, others)?;
                        let h = &a.tx.header;
                        let context = Cx { cosigners: others, ..cx(h, &signer, p) };
                        ch::check(ch::CHARTER, &a.tx.body, h, &p.rules)?;
                        let ch::Body { id, version, change } = ch::parse(ch::CHARTER, &a.tx.body)?;
                        let reads = amendments::Reads(&*s, Default::default());
                        let mut w = Overlay::new(&reads);
                        let result = amendments::apply(&mut w, &context, id, version, change);
                        if let Err(f) = result {
                            assert!(w.diff().is_empty());
                            return Err(f);
                        }
                        let diff = w.into_diff();
                        assert_eq!(diff.len(), 4);
                        let count = reads.1.get();
                        let base = if version == 0 { 12 } else { 17 };
                        let wallets = others.len() + 1;
                        assert!((base - 1 + 2 * wallets..=base + 3 * wallets).contains(&count), "{count}");
                        let mut growth = 0;
                        for (k, v) in &diff {
                            let body = v.as_ref().unwrap();
                            if chain_state::state::StateView::get(s, k).unwrap().is_none() {
                                growth += 64 + k.len() + body.len();
                            }
                        }
                        assert_eq!(growth, if version == 0 { 802 } else { 316 });
                        assert!(growth <= ch::state_bytes(ch::CHARTER).unwrap() as usize);
                        assert!(matches!(diff.get(&key(0xe158, &id, &[])), Some(Some(_))));
                        s.apply(&diff).unwrap();
                        Ok(())
                    }
                    #[test]
                    fn operational_edits_keep_the_original_protected_revision() {
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let mut s = world();
                            let at_creation = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                            amendments::capture(&mut s, &ID, &at_creation).unwrap();
                            let p = profile(version);
                            let pair = &[SECOND];
                            let reveal = input(&p, F, ch::CHARTER, charter(0));
                            let initial = s.roots();
                            assert!(amendments::mandate_version(&s, &ID).is_err());
                            assert_eq!(code_of(edit_limits(&mut s, &p, &reveal, &[])), codes::SIGNER_THRESHOLD);
                            assert_eq!(s.roots(), initial);
                            edit_limits(&mut s, &p, &reveal, pair).unwrap();
                            let first = assert_record(&s, 1);
                            let mut prior = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                            prior.paused = 1;
                            prior.out_day = chain_tx::champions::utc_day(BLOCK.time_ms);
                            prior.out_today = 29;
                            prior.frozen_since_ms = BLOCK.time_ms - DAY_MS;
                            prior.clear_at_ms = BLOCK.time_ms + 1;
                            typed::put(&mut s, &keys::champion(&ID), &prior).unwrap();
                            for (v, limit) in [(1, 200), (2, 10)] {
                                let edit = input(&p, F, ch::CHARTER, replace(charter(v), 6, Uint(limit)));
                                edit_limits(&mut s, &p, &edit, pair).unwrap();
                                let life = assert_record(&s, v as u32 + 1);
                                prior.charter_hash = life.charter;
                                assert_eq!(typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap(), prior);
                                assert_eq!(amendments::mandate_version(&s, &ID).unwrap(), 1);
                                assert_eq!(u128::from(amendments::post_limit(&s, &ID).unwrap()), limit);
                                assert_eq!(history(&s, 1), Some(first.bytes()));
                                let roots = s.roots();
                                assert_eq!(code_of(edit_limits(&mut s, &p, &edit, pair)), codes::STALE_VERSION);
                                assert_eq!(s.roots(), roots);
                            }
                            assert_eq!(assert_record(&s, 3).charter, first.charter);
                            let mut tampered = s.copy_full();
                            save(&mut tampered, &key(HISTORY, &ID, &1u32.to_be_bytes()), &[1]).unwrap();
                            assert_eq!(amendments::mandate_version(&tampered, &ID), Err(corrupt()));
                            let roots = tampered.roots();
                            let change = input(&p, F, ch::CHARTER, replace(charter(3), 6, Uint(11)));
                            assert_eq!(edit_limits(&mut tampered, &p, &change, pair), Err(corrupt()));
                            assert_eq!(tampered.roots(), roots);
                        }
                    }
                    #[test]
                    fn no_other_term_can_ride_with_a_post_limit_change() {
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let mut s = world();
                            let at_creation = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
                            amendments::capture(&mut s, &ID, &at_creation).unwrap();
                            let p = profile(version);
                            let pair = &[SECOND];
                            edit_limits(&mut s, &p, &input(&p, F, ch::CHARTER, charter(0)), pair).unwrap();
                            let roots = s.roots();
                            let over = replace(charter(1), 6, Uint(201));
                            assert_eq!(
                                code_of(
                                    ch::check(
                                        ch::CHARTER,
                                        &over,
                                        &input(&p, F, ch::CHARTER, charter(1)).tx.header,
                                        &p.rules
                                    )
                                    .map_err(Fail::from)
                                ),
                                0x3103
                            );
                            assert_eq!(s.roots(), roots);
                            let changed = Value::b32(&[93; 32]);
                            for (slot, value) in [
                                (2, changed.clone()),
                                (3, changed.clone()),
                                (4, Uint(1)),
                                (5, Bool(false)),
                                (7, Uint(9)),
                                (8, Uint(19)),
                                (9, changed.clone()),
                                (10, Uint(1_800_000_000_011)),
                                (11, changed.clone()),
                                (12, changed),
                            ] {
                                for limit in [10, 11] {
                                    let body = replace(replace(charter(1), 6, Uint(limit)), slot, value.clone());
                                    let edit = input(&p, F, ch::CHARTER, body);
                                    assert_eq!(code_of(edit_limits(&mut s, &p, &edit, pair)), 0x3105);
                                    assert_eq!(s.roots(), roots);
                                }
                            }
                        }
                    }

                    #[test]
                    fn restoring_the_same_charter_does_not_revive_an_older_grant() {
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let p = profile(version);
                            let mut s = world();
                            let pair = &[SECOND];
                            submit(&mut s, &p, &input(&p, F, ch::CHARTER, charter(0)), pair).unwrap();
                            let first = assert_record(&s, 1);
                            let grant = limit(1);
                            let row = key(MANDATES, &ID, &[]);
                            let mut raw = first.version.to_be_bytes().to_vec();
                            raw.extend(grant.bytes());
                            save(&mut s, &row, &raw).unwrap();
                            let now = BLOCK.time_ms;
                            assert_eq!(active_mandate(&s, &ID, now).unwrap(), Some(grant.clone()));

                            let raise = input(&p, F, ch::CHARTER, replace(charter(1), 6, Uint(200)));
                            submit(&mut s, &p, &raise, pair).unwrap();
                            let second = assert_record(&s, 2);
                            assert_ne!(first.charter, second.charter);
                            assert_eq!(active_mandate(&s, &ID, now).unwrap(), None);
                            assert_eq!(read(&s, &row).unwrap().as_ref(), Some(&raw));

                            submit(&mut s, &p, &input(&p, F, ch::CHARTER, charter(2)), pair).unwrap();
                            let restored = assert_record(&s, 3);
                            assert_eq!(restored.rules, first.rules);
                            assert_eq!(restored.charter, first.charter);
                            assert_eq!(history(&s, 1), Some(first.bytes()));
                            assert_eq!(history(&s, 2), Some(second.bytes()));
                            assert_eq!(active_mandate(&s, &ID, now).unwrap(), None);
                            assert_eq!(read(&s, &row).unwrap(), Some(raw));
                            assert_eq!(mandate(&s, &ID).unwrap(), Some((1, grant)));

                            let roots = s.roots();
                            assert_eq!(code_of(submit(&mut s, &p, &raise, pair)), codes::STALE_VERSION);
                            assert_eq!(s.roots(), roots);
                        }
                    }

                    #[test]
                    fn absent_decision_sources_cannot_be_replaced_by_founder_signatures() {
                        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                            let p = profile(version);
                            let mut s = world();
                            let pair = &[SECOND];
                            submit(&mut s, &p, &input(&p, F, ch::CHARTER, charter(0)), pair).unwrap();
                            let roots = s.roots();
                            let day = BLOCK.time_ms / DAY_MS;
                            for settle in [false, true] {
                                for (code, body) in [
                                    (ch::CONSTITUTION, proposal(1, day, settle, [9; 32])),
                                    (ch::MANDATE, grant(1, day, settle, &limit(1))),
                                ] {
                                    let a = input(&p, F, code, body);
                                    assert_eq!(code_of(submit(&mut s, &p, &a, pair)), codes::UNKNOWN_VERSION);
                                }
                            }
                            assert_eq!(s.roots(), roots);
                            assert_eq!(mandate(&s, &ID).unwrap(), None);
                            assert_record(&s, 1);
                        }
                    }
                }

                fn request(code: u16, body: Value) -> Op {
                    let op = Op::from_value(code, &body).unwrap();
                    assert_eq!(op.to_value(), body);
                    op
                }

                fn approved(s: &mut State, op: &Op) {
                    let before = s.roots();
                    assert_eq!(code_of(send(s, F, &[], DUE - 1, op)), codes::SIGNER_THRESHOLD);
                    assert_eq!(code_of(send(s, OTHER, &[], DUE - 1, op)), codes::NOT_FOUNDER);
                    assert_eq!(s.roots(), before);
                    send(s, F, &[SECOND], DUE - 1, op).unwrap();
                }

                #[test]
                fn approving_a_post_limit_cannot_raise_spending_or_reopen_a_locked_charter() {
                    let mut s = organisation();
                    approved(&mut s, &request(ch::CHARTER, charter(0)));
                    let before = assert_record(&s, 1);
                    let increased = replace(charter(1), 6, Uint(200));
                    let also_spend = request(ch::CHARTER, replace(increased.clone(), 8, Uint(21)));
                    let roots = s.roots();
                    assert_eq!(code_of(send(&mut s, F, &[SECOND], DUE - 1, &also_spend)), 0x3105);
                    assert_eq!(s.roots(), roots);
                    approved(&mut s, &request(ch::CHARTER, increased));
                    let mut expected = before.rules.clone();
                    expected.post_limit = 200;
                    assert_eq!(assert_record(&s, 2).rules, expected);
                    assert_eq!(history(&s, 1), Some(before.bytes()));
                    let freeze = replace(replace(charter(2), 6, Uint(200)), 5, Bool(false));
                    approved(&mut s, &request(ch::CHARTER, freeze));
                    expected.mutable = false;
                    assert_eq!(assert_record(&s, 3).rules, expected);
                    let thaw = request(ch::CHARTER, replace(charter(3), 6, Uint(200)));
                    let roots = s.roots();
                    assert_eq!(code_of(send(&mut s, F, &[SECOND], DUE - 1, &thaw)), 0x3105);
                    assert_eq!(code_of(send(&mut s, F, &[], DUE, &thaw)), 0x3105);
                    assert_eq!(s.roots(), roots);
                }

                #[test]
                fn a_matching_ballot_still_needs_the_founder_policy_at_settlement() {
                    let day = BLOCK.time_ms / DAY_MS;
                    let m = limit(1);
                    for (code, open, settle, change) in [
                        (
                            ch::CONSTITUTION,
                            proposal(1, day, false, [9; 32]),
                            proposal(1, day, true, [9; 32]),
                            ch::Proposal::Constitution([9; 32]),
                        ),
                        (
                            ch::MANDATE,
                            grant(1, day, false, &m),
                            grant(1, day, true, &m),
                            ch::Proposal::Mandate(m.clone()),
                        ),
                    ] {
                        let mut s = organisation();
                        let close = BLOCK.time_ms + DAY_MS;
                        let mut row = typed::get::<AccountPolicy, _>(&s, &keys::account_policy(&F)).unwrap();
                        row.pending.as_mut().unwrap().applies_at_ms = close + 1;
                        crate::policy::put(&mut s, &F, &row).unwrap();
                        approved(&mut s, &request(ch::CHARTER, charter(0)));
                        approved(&mut s, &request(code, open));
                        vote(&mut s, change.digest(&[8; 32], &ID, 1, day));
                        let at = close + 1;
                        let op = request(code, settle);
                        let roots = s.roots();
                        assert_eq!(code_of(send(&mut s, F, &[], close, &op)), codes::SIGNER_THRESHOLD);
                        assert_eq!(s.roots(), roots);
                        let mut early = s.copy_full();
                        send(&mut early, F, &[SECOND], close, &op).unwrap();
                        // The first pair is no longer a minimal signer set after the scheduled change.
                        assert_eq!(code_of(send(&mut s, F, &[SECOND], at, &op)), codes::SIGNER_THRESHOLD);
                        assert_eq!(code_of(send(&mut s, OTHER, &[], at, &op)), codes::NOT_FOUNDER);
                        assert_eq!(s.roots(), roots);
                        send(&mut s, F, &[], at, &op).unwrap();
                        assert_eq!(s.roots(), early.roots());
                        if code == ch::MANDATE {
                            assert_eq!(active_mandate(&s, &ID, at).unwrap(), Some(m.clone()));
                            assert_record(&s, 1);
                        } else {
                            assert_eq!(assert_record(&s, 2).rules.constitution, [9; 32]);
                            assert_eq!(mandate(&s, &ID).unwrap(), None);
                        }
                    }
                }

                #[test]
                fn a_policy_change_counts_only_when_due_and_cannot_reopen_the_legacy_route() {
                    let mut s = organisation();
                    let reveal = request(ch::CHARTER, charter(0));
                    approved(&mut s, &reveal);
                    let first = assert_record(&s, 1);
                    let roots = s.roots();
                    let update = Op::ChampionUpdate(ChampionUpdate {
                        champion: ID,
                        fields: UPDATE_CHARTER,
                        charter_hash: [8; 32],
                        daily_out_cap: 0,
                        paused: 0,
                    });
                    assert_eq!(code_of(send(&mut s, F, &[], DUE - 1, &update)), codes::SIGNER_THRESHOLD);
                    assert_eq!(code_of(send(&mut s, F, &[SECOND], DUE - 1, &update)), 0x3105);
                    assert_eq!(code_of(send(&mut s, F, &[], DUE, &update)), 0x3105);
                    assert_eq!(s.roots(), roots);
                    let edit = request(ch::CHARTER, replace(charter(1), 8, Uint(19)));
                    assert_eq!(code_of(send(&mut s, F, &[], DUE - 1, &edit)), codes::SIGNER_THRESHOLD);
                    assert_eq!(s.roots(), roots);
                    send(&mut s, F, &[], DUE, &edit).unwrap();
                    assert_record(&s, 2);
                    assert_eq!(history(&s, 1), Some(first.bytes()));
                }

                #[test]
                fn founder_approval_never_substitutes_for_the_preview_ballot() {
                    let day = BLOCK.time_ms / DAY_MS;
                    let m = limit(1);
                    for (code, open, settle, change, missing) in [
                        (
                            ch::CONSTITUTION,
                            proposal(1, day, false, [9; 32]),
                            proposal(1, day, true, [9; 32]),
                            ch::Proposal::Constitution([9; 32]),
                            0x3107,
                        ),
                        (
                            ch::MANDATE,
                            grant(1, day, false, &m),
                            grant(1, day, true, &m),
                            ch::Proposal::Mandate(m.clone()),
                            0x311d,
                        ),
                    ] {
                        for supported in [false, true] {
                            let mut s = organisation();
                            approved(&mut s, &request(ch::CHARTER, charter(0)));
                            let first = assert_record(&s, 1);
                            approved(&mut s, &request(code, open.clone()));
                            assert_eq!(assert_record(&s, 1), first);
                            assert_eq!(mandate(&s, &ID).unwrap(), None);
                            if supported {
                                vote(&mut s, change.digest(&[8; 32], &ID, 1, day));
                            }
                            let roots = s.roots();
                            let at = BLOCK.time_ms + DAY_MS;
                            let result = send(&mut s, F, &[], at, &request(code, settle.clone()));
                            if !supported {
                                assert_eq!(code_of(result), missing);
                                assert_eq!(s.roots(), roots);
                            } else {
                                result.unwrap();
                                if code == ch::MANDATE {
                                    assert_eq!(active_mandate(&s, &ID, at).unwrap(), Some(m.clone()));
                                    assert_eq!(assert_record(&s, 1), first);
                                    assert_eq!(history(&s, 2), None);
                                } else {
                                    assert_eq!(assert_record(&s, 2).rules.constitution, [9; 32]);
                                    assert_eq!(mandate(&s, &ID).unwrap(), None);
                                }
                            }
                            assert_eq!(history(&s, 1), Some(first.bytes()));
                        }
                    }
                }
            }

            fn support(s: &mut State, v: u32, dt: u64, m: &ch::Mandate) {
                let day = (BLOCK.time_ms + dt) / DAY_MS;
                execute(s, F, ch::MANDATE, &grant(v, day, false, m), dt).unwrap();
                vote_at(s, ch::Proposal::Mandate(m.clone()).digest(&[8; 32], &ID, v, day), dt);
            }

            mod mandate_records {
                use super::*;
                const DAY: u64 = BLOCK.time_ms / DAY_MS;

                fn opened() -> State {
                    let mut s = state();
                    execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
                    s
                }

                fn refuses_record(version: u32, m: &ch::Mandate) {
                    let mut s = opened();
                    let mut row = version.to_be_bytes().to_vec();
                    row.extend(m.bytes());
                    save(&mut s, &key(MANDATES, &ID, &[]), &row).unwrap();
                    let roots = s.roots();
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms), Err(corrupt()));
                    let next = limit(m.sequence + 1);
                    let body = grant(1, DAY, false, &next);
                    assert_eq!(execute(&mut s, F, ch::MANDATE, &body, 0), Err(corrupt()));
                    assert_eq!(s.roots(), roots);
                }

                #[test]
                fn the_wire_and_stored_record_reject_the_same_inconsistent_limits() {
                    for malformed in [
                        limit(0),
                        ch::Mandate { recipient: [0; 32], ..limit(1) },
                        ch::Mandate { per_act: 11, ..limit(1) },
                        ch::Mandate { per_act: 0, ..limit(1) },
                        ch::Mandate { per_day: 0, ..limit(1) },
                        ch::Mandate { per_act: 0, per_day: 0, ..limit(1) },
                        ch::Mandate { expires: 0, ..limit(1) },
                    ] {
                        let mut s = opened();
                        unchanged(&mut s, F, ch::MANDATE, &grant(1, DAY, false, &malformed), 0, 0x311d);
                        refuses_record(1, &malformed);
                    }
                }

                #[test]
                fn only_the_matching_charter_can_supply_current_limits() {
                    let s = opened();
                    let mut life = current(&s, &ID).unwrap();
                    assert_eq!(check_mandate_version(1, &limit(1), &life), Ok(()));
                    life.rules.kind = 1;
                    assert_eq!(check_mandate_version(1, &limit(1), &life), Err(corrupt()));
                    refuses_record(0, &limit(1));
                    refuses_record(2, &limit(1));
                    for m in [
                        ch::Mandate { per_act: 11, per_day: 11, ..limit(1) },
                        ch::Mandate { per_day: 21, ..limit(1) },
                        ch::Mandate { recipient: [8; 32], ..limit(1) },
                        ch::Mandate { per_act: 0, per_day: 0, expires: 0, ..limit(1) },
                    ] {
                        assert!(ch::parse(ch::MANDATE, &grant(1, DAY, false, &m)).is_ok());
                        refuses_record(1, &m);
                    }
                }

                #[test]
                fn withdrawal_and_expiry_leave_the_sequence_taken() {
                    let mut s = opened();
                    let first = ch::Mandate { per_act: 10, per_day: 20, ..limit(1) };
                    support(&mut s, 1, 0, &first);
                    execute(&mut s, F, ch::MANDATE, &grant(1, DAY, true, &first), DAY_MS).unwrap();
                    assert_eq!(active_mandate(&s, &ID, first.expires - 1).unwrap(), Some(first.clone()));
                    assert_eq!(active_mandate(&s, &ID, first.expires).unwrap(), None);
                    let stop = ch::Mandate { per_act: 0, per_day: 0, expires: 0, ..limit(2) };
                    support(&mut s, 1, DAY_MS, &stop);
                    execute(&mut s, F, ch::MANDATE, &grant(1, DAY + 1, true, &stop), 2 * DAY_MS).unwrap();
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + 2 * DAY_MS).unwrap(), None);
                    assert_eq!(mandate(&s, &ID).unwrap(), Some((1, stop)));
                    unchanged(&mut s, F, ch::MANDATE, &grant(1, DAY + 2, false, &limit(2)), 2 * DAY_MS, 0x311d);
                    support(&mut s, 1, 2 * DAY_MS, &limit(3));
                }

                #[test]
                fn successive_tightenings_keep_the_older_grant_and_its_sequence() {
                    let mut s = opened();
                    let first = limit(1);
                    support(&mut s, 1, 0, &first);
                    execute(&mut s, F, ch::MANDATE, &grant(1, DAY, true, &first), DAY_MS).unwrap();
                    let now = BLOCK.time_ms + DAY_MS;
                    let raw = read(&s, &key(MANDATES, &ID, &[])).unwrap().unwrap();
                    assert_eq!(active_mandate(&s, &ID, now).unwrap(), Some(first.clone()));
                    for (v, act, day) in [(1, 4, 8), (2, 3, 4)] {
                        let edit = replace(replace(charter(v), 7, Uint(act)), 8, Uint(day));
                        execute(&mut s, F, ch::CHARTER, &edit, DAY_MS).unwrap();
                        assert_record(&s, v as u32 + 1);
                        assert_eq!(active_mandate(&s, &ID, now).unwrap(), None);
                        assert_eq!(read(&s, &key(MANDATES, &ID, &[])).unwrap().as_ref(), Some(&raw));
                        assert_eq!(mandate(&s, &ID).unwrap(), Some((1, first.clone())));
                    }
                    let next = ch::Mandate { per_act: 3, per_day: 4, ..limit(2) };
                    let stale = ch::Mandate { sequence: 1, ..next.clone() };
                    unchanged(&mut s, F, ch::MANDATE, &grant(3, DAY + 1, false, &stale), DAY_MS, 0x311d);
                    support(&mut s, 3, DAY_MS, &next);
                    execute(&mut s, F, ch::MANDATE, &grant(3, DAY + 1, true, &next), 2 * DAY_MS).unwrap();
                    assert_eq!(mandate(&s, &ID).unwrap(), Some((3, next.clone())));
                    assert_eq!(active_mandate(&s, &ID, now + DAY_MS).unwrap(), Some(next));
                }

                #[test]
                fn suspension_does_not_hide_a_different_grant_recipient() {
                    let mut s = opened();
                    let first = limit(1);
                    support(&mut s, 1, 0, &first);
                    execute(&mut s, F, ch::MANDATE, &grant(1, DAY, true, &first), DAY_MS).unwrap();
                    execute(&mut s, F, ch::CHARTER, &replace(charter(1), 8, Uint(19)), DAY_MS).unwrap();
                    let mut life = assert_record(&s, 2);
                    assert_eq!(check_mandate_version(1, &first, &life), Ok(()));
                    life.rules.kind = 1;
                    assert_eq!(check_mandate_version(1, &first, &life), Err(corrupt()));
                    let bad = ch::Mandate { recipient: [9; 32], ..first };
                    let mut bytes = 1u32.to_be_bytes().to_vec();
                    bytes.extend(bad.bytes());
                    save(&mut s, &key(MANDATES, &ID, &[]), &bytes).unwrap();
                    let roots = s.roots();
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + DAY_MS), Err(corrupt()));
                    assert_eq!(
                        execute(&mut s, F, ch::MANDATE, &grant(2, DAY + 1, false, &limit(2)), DAY_MS),
                        Err(corrupt())
                    );
                    assert_eq!(s.roots(), roots);
                    assert_eq!(mandate(&s, &ID).unwrap(), Some((1, bad)));
                }

                #[test]
                fn an_older_larger_mandate_is_suspended_without_losing_its_sequence() {
                    let mut s = opened();
                    let first = limit(1);
                    support(&mut s, 1, 0, &first);
                    execute(&mut s, F, ch::MANDATE, &grant(1, DAY, true, &first), DAY_MS).unwrap();
                    let lower = replace(replace(charter(1), 7, Uint(3)), 8, Uint(4));
                    execute(&mut s, F, ch::CHARTER, &lower, DAY_MS).unwrap();
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + DAY_MS).unwrap(), None);
                    assert_eq!(mandate(&s, &ID).unwrap(), Some((1, first)));
                    let next = ch::Mandate { per_act: 3, per_day: 4, ..limit(2) };
                    let stale = ch::Mandate { sequence: 1, ..next.clone() };
                    unchanged(&mut s, F, ch::MANDATE, &grant(2, DAY + 1, false, &stale), DAY_MS, 0x311d);
                    support(&mut s, 2, DAY_MS, &next);
                    execute(&mut s, F, ch::MANDATE, &grant(2, DAY + 1, true, &next), 2 * DAY_MS).unwrap();
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + 2 * DAY_MS).unwrap(), Some(next));
                }
            }

            #[test]
            fn an_unexpired_approval_does_not_follow_an_amendment_or_reset_its_sequence() {
                let mut s = state();
                execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
                let m = limit(1);
                let day = BLOCK.time_ms / DAY_MS;
                support(&mut s, 1, 0, &m);
                execute(&mut s, F, ch::MANDATE, &grant(1, day, true, &m), DAY_MS).unwrap();
                let now = BLOCK.time_ms + DAY_MS;
                assert_eq!(active_mandate(&s, &ID, now).unwrap(), Some(m.clone()));
                unchanged(&mut s, F, ch::CHARTER, &replace(charter(1), 8, Uint(21)), DAY_MS, 0x3105);
                assert_eq!(active_mandate(&s, &ID, now).unwrap(), Some(m.clone()));
                execute(&mut s, F, ch::CHARTER, &replace(charter(1), 8, Uint(19)), DAY_MS).unwrap();
                assert_eq!(active_mandate(&s, &ID, now).unwrap(), None);
                assert_eq!(mandate(&s, &ID).unwrap(), Some((1, m.clone())));
                unchanged(&mut s, F, ch::MANDATE, &grant(2, day + 1, false, &m), DAY_MS, 0x311d);
                let next = limit(2);
                let too_high = ch::Mandate { per_day: 20, ..next.clone() };
                unchanged(&mut s, F, ch::MANDATE, &grant(2, day + 1, false, &too_high), DAY_MS, 0x311d);
                support(&mut s, 2, DAY_MS, &next);
                assert_eq!(active_mandate(&s, &ID, now).unwrap(), None);
                execute(&mut s, F, ch::MANDATE, &grant(2, day + 1, true, &next), 2 * DAY_MS).unwrap();
                assert_eq!(active_mandate(&s, &ID, now + DAY_MS).unwrap(), Some(next.clone()));
                assert_eq!(active_mandate(&s, &ID, next.expires).unwrap(), None);
            }

            #[test]
            fn pending_support_cannot_approve_another_recipient_or_revision() {
                let mut s = state();
                execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
                let m = limit(1);
                let day = BLOCK.time_ms / DAY_MS;
                support(&mut s, 1, 0, &m);
                let body = grant(1, day, true, &m);
                unchanged(&mut s, F, ch::MANDATE, &replace(body.clone(), 5, Value::b32(&[8; 32])), DAY_MS, 0x311d);
                unchanged(&mut s, F, ch::MANDATE, &replace(body.clone(), 7, Uint(11)), DAY_MS, 0x311d);
                execute(&mut s, F, ch::CHARTER, &replace(charter(1), 8, Uint(19)), DAY_MS).unwrap();
                unchanged(&mut s, F, ch::MANDATE, &body, DAY_MS, codes::STALE_VERSION);
                unchanged(&mut s, F, ch::MANDATE, &grant(2, day, true, &m), DAY_MS, 0x311d);
                assert!(mandate(&s, &ID).unwrap().is_none());
            }

            // Exercise the preview handlers without admitting their operations.
            // Neither the test elector nor the founder stands for an organisation vote.
            mod mandate_changes {
                use super::*;
                use chain_state::{Entries, Overlay, StateError, StateView};

                const ROUND: u64 = BLOCK.time_ms / DAY_MS;
                const D: u64 = DAY_MS;

                fn opened() -> State {
                    let mut s = state();
                    execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
                    s
                }

                fn installed() -> State {
                    let mut s = opened();
                    let first = limit(1);
                    support(&mut s, 1, 0, &first);
                    execute(&mut s, F, ch::MANDATE, &grant(1, ROUND, true, &first), D).unwrap();
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + D).unwrap(), Some(first));
                    s
                }

                fn withdraw(seq: u32) -> ch::Mandate {
                    ch::Mandate { per_act: 0, per_day: 0, expires: 0, ..limit(seq) }
                }

                #[test]
                fn a_closed_vote_cannot_grant_an_expired_role_or_change_the_signer() {
                    let mut s = opened();
                    unchanged(&mut s, F, ch::MANDATE, &grant(1, ROUND, false, &withdraw(1)), 0, 0x311d);
                    for extra in [0, 1] {
                        let m = ch::Mandate { expires: BLOCK.time_ms + D + extra, ..limit(1) };
                        support(&mut s, 1, 0, &m);
                        let body = grant(1, ROUND, true, &m);
                        unchanged(&mut s, F, ch::MANDATE, &body, D - 1, 0x311d);
                        unchanged(&mut s, OTHER, ch::MANDATE, &body, D, codes::NOT_FOUNDER);
                        if extra == 0 {
                            unchanged(&mut s, F, ch::MANDATE, &body, D, 0x311d);
                            assert!(mandate(&s, &ID).unwrap().is_none());
                        } else {
                            execute(&mut s, F, ch::MANDATE, &body, D).unwrap();
                            assert_eq!(active_mandate(&s, &ID, m.expires - 1).unwrap().as_ref(), Some(&m));
                            assert_eq!(active_mandate(&s, &ID, m.expires).unwrap(), None);
                            assert_eq!(mandate(&s, &ID).unwrap(), Some((1, m)));
                        }
                    }
                }

                #[test]
                fn replacement_and_withdrawal_compete_for_one_sequence() {
                    let mut base = installed();
                    let replace = ch::Mandate { per_act: 4, ..limit(2) };
                    let stop = withdraw(2);
                    for next in [&replace, &stop] {
                        support(&mut base, 1, D, next);
                    }
                    let t = BLOCK.time_ms + 2 * D;
                    assert_eq!(active_mandate(&base, &ID, t).unwrap(), Some(limit(1)));
                    for (chosen, late) in [(&replace, &stop), (&stop, &replace)] {
                        let mut s = base.copy_full();
                        let settle = grant(1, ROUND + 1, true, chosen);
                        execute(&mut s, F, ch::MANDATE, &settle, 2 * D).unwrap();
                        unchanged(&mut s, F, ch::MANDATE, &settle, 2 * D, 0x311d);
                        unchanged(&mut s, F, ch::MANDATE, &grant(1, ROUND + 1, true, late), 2 * D, 0x311d);
                        assert_eq!(mandate(&s, &ID).unwrap(), Some((1, chosen.clone())));
                        assert_eq!(
                            active_mandate(&s, &ID, t).unwrap().as_ref(),
                            (chosen.expires != 0).then_some(chosen)
                        );
                        assert_eq!(assert_record(&s, 1), assert_record(&base, 1));
                        let third = limit(3);
                        unchanged(&mut s, F, ch::MANDATE, &grant(1, ROUND + 1, true, &third), 2 * D, 0x311d);
                        support(&mut s, 1, 2 * D, &third);
                        execute(&mut s, F, ch::MANDATE, &grant(1, ROUND + 2, true, &third), 3 * D).unwrap();
                        assert_eq!(active_mandate(&s, &ID, t + D).unwrap(), Some(third));
                    }
                }

                struct Interrupt<'a> {
                    overlay: Overlay<'a, State>,
                    stop: Vec<u8>,
                }

                impl StateView for Interrupt<'_> {
                    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                        self.overlay.get(k)
                    }
                    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
                        self.overlay.range_counted(prefix, count)
                    }
                }

                impl StateWrite for Interrupt<'_> {
                    fn set(&mut self, k: &[u8], v: Vec<u8>) -> Result<(), StateError> {
                        if k == self.stop.as_slice() {
                            return Err(StateError::Stale);
                        }
                        self.overlay.set(k, v)
                    }
                    fn delete(&mut self, _: &[u8]) -> Result<(), StateError> {
                        panic!("unexpected deletion")
                    }
                }

                fn at_close(s: &mut dyn StateWrite, op: u16, body: &Value) -> Result<(), Fail> {
                    let address = [F[0]; 20];
                    let h = TxHeader {
                        rule_version: 19,
                        fee_mode: 3,
                        key_type: 1,
                        principal: F,
                        key_id: address_word(&address),
                        ..Default::default()
                    };
                    let p = Params::new(Rules::rule19_preview([8; 32]));
                    let w = Signer::Wallet { address };
                    let block = crate::params::Block { height: 10, time_ms: BLOCK.time_ms + 2 * D };
                    run(s, &Cx { block: &block, ..cx(&h, &w, &p) }, op, body)
                }

                fn interrupt_each_write(s: &mut State, op: u16, body: &Value, keys: &[Vec<u8>]) {
                    let roots = s.roots();
                    for (n, k) in keys.iter().enumerate() {
                        let mut attempt = Interrupt { overlay: Overlay::new(s), stop: k.clone() };
                        assert_eq!(
                            at_close(&mut attempt, op, body),
                            Err(Fail::Stop(ExecError::State(AccessError::State(StateError::Stale))))
                        );
                        assert_eq!(attempt.overlay.diff().len(), n);
                        drop(attempt);
                        assert_eq!(s.roots(), roots);
                    }
                    let mut retry = Overlay::new(s);
                    at_close(&mut retry, op, body).unwrap();
                    let changes = retry.into_diff();
                    assert_eq!(changes.len(), keys.len());
                    for k in keys {
                        assert!(matches!(changes.get(k), Some(Some(_))));
                    }
                    s.apply(&changes).unwrap();
                }

                #[test]
                fn protected_changes_do_not_reset_prior_spending_or_a_settled_slot() {
                    let mut s = installed();
                    let at = ROUND + 1;
                    let next = withdraw(2);
                    support(&mut s, 1, D, &next);
                    let constitution = [9; 32];
                    execute(&mut s, F, ch::CONSTITUTION, &proposal(1, at, false, constitution), D).unwrap();
                    vote_at(&mut s, ch::Proposal::Constitution(constitution).digest(&[8; 32], &ID, 1, at), D);

                    // Existing synthetic records, not a new payment or a committee proof.
                    let digest = [11u8; 32];
                    let day = ROUND + 2;
                    let index = 2u16;
                    let spend = key(SPEND, &ID, &day.to_be_bytes());
                    let settled = key(SETTLED, &ID, &[&day.to_be_bytes()[..], &index.to_be_bytes()].concat());
                    let latest = key(LATEST, &ID, &[]);
                    let mut entry = digest.to_vec();
                    entry.extend([12u8; 32]);
                    entry.extend(1u32.to_be_bytes());
                    entry.extend(day.to_be_bytes());
                    entry.extend(index.to_be_bytes());
                    save(&mut s, &spend, &8u128.to_be_bytes()).unwrap();
                    save(&mut s, &settled, &digest).unwrap();
                    save(&mut s, &latest, &entry).unwrap();
                    let record = keys::champion(&ID);
                    let mut rec = typed::get::<Champion, _>(&s, &record).unwrap();
                    rec.out_day = u32::try_from(day).unwrap();
                    rec.out_today = 8;
                    typed::put(&mut s, &record, &rec).unwrap();
                    let first = assert_record(&s, 1);
                    let rows = [record.clone(), key(HISTORY, &ID, &2u32.to_be_bytes()), key(LIFE, &ID, &[])];
                    let tightened = replace(charter(1), 8, Uint(19));
                    for (op, body) in
                        [(ch::CHARTER, tightened), (ch::CONSTITUTION, proposal(1, at, true, constitution))]
                    {
                        let mut branch = s.copy_full();
                        interrupt_each_write(&mut branch, op, &body, &rows);
                        let second = assert_record(&branch, 2);
                        let mut rules = first.rules.clone();
                        if op == ch::CHARTER {
                            rules.per_day = 19;
                        } else {
                            rules.constitution = constitution;
                        }
                        assert_eq!(second.rules, rules);
                        let mut expected = typed::get::<Champion, _>(&s, &record).unwrap();
                        expected.charter_hash = second.charter;
                        assert_eq!(typed::get::<Champion, _>(&branch, &record).unwrap(), expected);
                        assert_eq!(history(&branch, 1), Some(first.bytes()));
                        assert_eq!(active_mandate(&branch, &ID, BLOCK.time_ms + 2 * D).unwrap(), None);
                        assert_eq!(mandate(&branch, &ID).unwrap(), Some((1, limit(1))));
                        unchanged(&mut branch, F, ch::MANDATE, &grant(1, at, true, &next), 2 * D, codes::STALE_VERSION);
                        unchanged(&mut branch, F, ch::MANDATE, &grant(2, at, true, &next), 2 * D, 0x311d);
                        for k in [&spend, &settled, &latest] {
                            assert_eq!(branch.get(k).unwrap(), s.get(k).unwrap());
                        }
                        let wake = latest_wake(&branch, &ID).unwrap().unwrap();
                        assert_eq!((wake.wake, wake.index, wake.digest, wake.version), (day, index, digest, 1));
                    }
                }

                #[test]
                fn a_failed_withdrawal_keeps_the_old_mandate_until_it_settles() {
                    let mut s = installed();
                    let stop = withdraw(2);
                    support(&mut s, 1, D, &stop);
                    let body = grant(1, ROUND + 1, true, &stop);
                    let first = assert_record(&s, 1);
                    let mut expired = s.copy_full();
                    unchanged(&mut expired, F, ch::MANDATE, &body, 3 * D, 0x311d);
                    assert_eq!(active_mandate(&expired, &ID, BLOCK.time_ms + 3 * D).unwrap(), Some(limit(1)));
                    interrupt_each_write(&mut s, ch::MANDATE, &body, &[key(MANDATES, &ID, &[])]);
                    assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + 2 * D).unwrap(), None);
                    assert_eq!(mandate(&s, &ID).unwrap(), Some((1, stop)));
                    assert_eq!(assert_record(&s, 1), first);
                }
            }

            // Exercise only the inner preview action. This fixture proves no NETWORK verdict.
            fn action(s: &mut State, op: u16, created: u64, id: u8) -> Result<(), Fail> {
                let tag = if op == FREEZE_APPLY.0 {
                    "FreezeApplyBody(bytes32 championId)"
                } else {
                    "FreezeLiftBody(bytes32 championId)"
                };
                let p = typed::Proposal2 {
                    account: network::account(),
                    op_type: op,
                    op_version: 1,
                    action: ID.to_vec(),
                    action_hash: chain_tx::hash::Abi::tagged(tag).bytes32(&ID).hash(),
                    status: typed::Proposal::OPEN,
                    created_ms: created,
                    expires_ms: created + DAY_MS,
                    ..Default::default()
                };
                let params = Params::new(Rules::rule19_preview([8; 32]));
                let h = testkit::wallet_header();
                let signer = Signer::Wallet { address: [8; 20] };
                gov::execute_freeze(s, &cx(&h, &signer, &params), &[id; 32], &p)
            }

            #[test]
            fn a_temporary_stop_neither_rewrites_the_charter_nor_unlocks_it_on_lift() {
                let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
                for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    r.version = v;
                    r.define(chain_tx::versions::definition(v).unwrap());
                    for op in [ch::MANDATE, FREEZE_APPLY.0, FREEZE_LIFT.0] {
                        assert!(!r.runs(op, 1));
                        assert!(!r.accepts_op(op, 1));
                    }
                }
                let mut s = state();
                let mut principal = testkit::principal();
                principal.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
                typed::put(&mut s, &keys::principal(&ID), &principal).unwrap();
                execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
                let old = assert_record(&s, 1);
                let now = BLOCK.time_ms;
                action(&mut s, FREEZE_APPLY.0, now - 500, 80).unwrap();
                assert!(gov::frozen(&s, &ID, now).unwrap());
                assert_eq!(assert_record(&s, 1), old);
                let lock = replace(charter(1), 5, Bool(false));
                unchanged(&mut s, OTHER, ch::CHARTER, &lock, 0, codes::NOT_FOUNDER);
                execute(&mut s, F, ch::CHARTER, &lock, 0).unwrap();
                assert!(gov::frozen(&s, &ID, now).unwrap());
                let locked = assert_record(&s, 2);
                assert!(!locked.rules.mutable);
                let roots = s.roots();
                assert_eq!(code_of(action(&mut s, FREEZE_LIFT.0, now - 501, 81)), 0x3125);
                assert_eq!(s.roots(), roots);
                action(&mut s, FREEZE_LIFT.0, now - 499, 82).unwrap();
                assert!(!gov::frozen(&s, &ID, now).unwrap());
                unchanged(&mut s, F, ch::CHARTER, &charter(2), 0, 0x3105);
                assert_eq!(assert_record(&s, 2), locked);
                assert_eq!(history(&s, 1), Some(old.bytes()));
            }
        }

        #[test]
        fn parser_success_does_not_open_a_network_operation() {
            use chain_tx::versions;
            for version in 18..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                let mut active = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
                for v in 1..=version {
                    active.version = v;
                    active.define(versions::definition(v).unwrap());
                    if let Some(e) = versions::entry_params(v) {
                        active.apply_params(&e).unwrap();
                    }
                }
                if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                    active.currency_asset = chain_tx::ids::asset_6529();
                    active.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
                    active.issuance_start_day = 20810;
                }
                assert_eq!(active.joint_19(), version >= 19);
                // Preserve the parser-only negative separately from the exact scheduled pairs.
                let mut rules = active.clone();
                rules.ops.retain(|&(op, _)| op != ch::CHARTER && op != ch::CONSTITUTION);
                for (code, body) in [(ch::CHARTER, charter(0)), (ch::CONSTITUTION, proposal(1, 7, false, [9; 32]))] {
                    for form in [0, 1, 2, 3, u16::MAX] {
                        let enabled = version >= 19 && matches!((code, form), (ch::CHARTER, 1) | (ch::CONSTITUTION, 2));
                        assert_eq!(active.runs(code, form), enabled);
                        assert_eq!(active.accepts_op(code, form), enabled);
                        assert!(!rules.runs(code, form) && !rules.accepts_op(code, form));
                    }
                    assert!(ch::parse(code, &body).is_ok());
                    assert!(!rules.runs(code, 1));
                    assert!(!rules.accepts_op(code, 1));
                    let Struct(mut fields) = body else { unreachable!() };
                    fields.push(Bool(true));
                    assert_eq!(ch::parse(code, &Struct(fields)).unwrap_err().code, codes::MALFORMED);
                }
            }
        }

        #[test]
        fn preview_requires_the_founder_and_original_commitment_before_any_change() {
            let mut s = state();
            let round = BLOCK.time_ms / DAY_MS;
            let open = proposal(1, round, false, [9; 32]);
            unchanged(&mut s, F, ch::CONSTITUTION, &open, 0, codes::TARGET_INACTIVE);
            unchanged(&mut s, OTHER, ch::CHARTER, &charter(0), 0, codes::NOT_FOUNDER);
            unchanged(&mut s, F, ch::CHARTER, &replace(charter(0), 6, Uint(11)), 0, 0x3104);
            assert_eq!(history(&s, 1), None);
            execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
            let old = assert_record(&s, 1);
            unchanged(&mut s, F, ch::CHARTER, &charter(0), 0, codes::STALE_VERSION);
            unchanged(&mut s, OTHER, ch::CONSTITUTION, &open, 0, codes::NOT_FOUNDER);
            execute(&mut s, F, ch::RESIGN, &change(1), 0).unwrap();
            assert!(assert_record(&s, 2).resigned);
            let next = proposal(2, round, false, [9; 32]);
            unchanged(&mut s, F, ch::CONSTITUTION, &next, 0, codes::NOT_FOUNDER);
            unchanged(&mut s, F, ch::CHARTER, &replace(charter(2), 8, Uint(18)), 0, codes::NOT_FOUNDER);
            assert_eq!(history(&s, 1), Some(old.bytes()));
        }

        #[test]
        fn preview_locks_and_numeric_limits_survive_a_tightening() {
            let mut s = state();
            execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
            let old = assert_record(&s, 1);
            let changed = replace(charter(1), 8, Uint(19));
            unchanged(&mut s, F, ch::CHARTER, &replace(changed.clone(), 6, Uint(201)), 0, 0x3103);
            for (i, value) in [
                (3, Value::b32(&[9; 32])),
                (4, Uint(3)),
                (7, Uint(11)),
                (8, Uint(21)),
                (9, Value::b32(&[9; 32])),
                (10, Uint(1_800_000_000_011)),
                (11, Value::b32(&[9; 32])),
                (12, Value::b32(&[9; 32])),
            ] {
                unchanged(&mut s, F, ch::CHARTER, &replace(changed.clone(), i, value), 0, 0x3105);
            }
            execute(&mut s, F, ch::CHARTER, &replace(changed, 5, Bool(false)), 0).unwrap();
            let locked = assert_record(&s, 2);
            assert!(!locked.rules.mutable);
            assert_eq!(history(&s, 1), Some(old.bytes()));
            unchanged(&mut s, F, ch::CHARTER, &replace(charter(2), 8, Uint(19)), 0, 0x3105);
            let next = proposal(2, BLOCK.time_ms / DAY_MS, false, [9; 32]);
            unchanged(&mut s, F, ch::CONSTITUTION, &next, 0, 0x3105);
        }

        #[test]
        fn preview_only_a_matching_ballot_settles_between_close_and_expiry() {
            let mut s = state();
            execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
            let old = assert_record(&s, 1);
            let round = BLOCK.time_ms / DAY_MS;
            let hash = [9; 32];
            let open = proposal(1, round, false, hash);
            let settle = proposal(1, round, true, hash);
            unchanged(&mut s, F, ch::CONSTITUTION, &proposal(1, round, false, [0; 32]), 0, 0x3104);
            unchanged(&mut s, F, ch::CONSTITUTION, &proposal(1, round + 1, false, hash), 0, 0x3120);
            execute(&mut s, F, ch::CONSTITUTION, &open, 0).unwrap();
            assert_eq!(assert_record(&s, 1), old);
            unchanged(&mut s, F, ch::CONSTITUTION, &open, 0, codes::ALREADY_EXISTS);
            unchanged(&mut s, F, ch::CONSTITUTION, &settle, DAY_MS, 0x3107);

            // The preview's recorded elector is a fixture, not an adopted voting threshold.
            let digest = ch::Proposal::Constitution(hash).digest(&[8; 32], &ID, 1, round);
            vote(&mut s, digest);
            assert_eq!(assert_record(&s, 1), old);
            unchanged(&mut s, F, ch::CONSTITUTION, &settle, DAY_MS - 1, 0x3107);
            for other in [proposal(1, round, true, [10; 32]), proposal(1, round + 1, true, hash)] {
                unchanged(&mut s, F, ch::CONSTITUTION, &other, DAY_MS, 0x3107);
            }
            let mut expired = s.copy_full();
            unchanged(&mut expired, F, ch::CONSTITUTION, &settle, 2 * DAY_MS, 0x3107);
            execute(&mut s, F, ch::CONSTITUTION, &settle, DAY_MS).unwrap();
            let mut expected = old.rules.clone();
            expected.constitution = hash;
            assert_eq!(assert_record(&s, 2).rules, expected);
            assert_eq!(history(&s, 1), Some(old.bytes()));
            unchanged(&mut s, F, ch::CONSTITUTION, &settle, DAY_MS, codes::STALE_VERSION);
        }

        #[test]
        fn preview_ballot_cannot_follow_the_champion_to_a_new_charter() {
            let mut s = state();
            execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
            let round = BLOCK.time_ms / DAY_MS;
            let hash = [9; 32];
            execute(&mut s, F, ch::CONSTITUTION, &proposal(1, round, false, hash), 0).unwrap();
            vote(&mut s, ch::Proposal::Constitution(hash).digest(&[8; 32], &ID, 1, round));
            execute(&mut s, F, ch::CHARTER, &replace(charter(1), 8, Uint(19)), 0).unwrap();
            let settle = proposal(1, round, true, hash);
            unchanged(&mut s, F, ch::CONSTITUTION, &settle, DAY_MS, codes::STALE_VERSION);
            unchanged(&mut s, F, ch::CONSTITUTION, &proposal(2, round, true, hash), DAY_MS, 0x3107);
            assert_eq!(assert_record(&s, 2).constitution, [4; 32]);
        }
    }

    #[test]
    fn commit_reveal_resign_and_dissolve() {
        let mut s = state();
        let roots = s.roots();
        assert_eq!(code_of(execute(&mut s, OTHER, ch::CHARTER, &charter(0), 0)), codes::NOT_FOUNDER);
        let Struct(mut wrong) = charter(0) else { unreachable!() };
        wrong[6] = Uint(11);
        assert_eq!(code_of(execute(&mut s, F, ch::CHARTER, &Struct(wrong), 0)), 0x3104);
        assert_eq!(s.roots(), roots);
        execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
        assert_eq!(code_of(legacy_update(&s, &ID)), 0x3105);
        let Struct(mut v) = charter(1) else { unreachable!() };
        v[8] = Uint(21);
        assert_eq!(code_of(execute(&mut s, F, ch::CHARTER, &Struct(v.clone()), 0)), 0x3105);
        v[8] = Uint(19);
        v[6] = Uint(200);
        execute(&mut s, F, ch::CHARTER, &Struct(v), 0).unwrap();
        assert_eq!(current(&s, &ID).unwrap().rules.per_day, 19);
        assert_eq!(code_of(execute(&mut s, F, ch::RESIGN, &change(1), 0)), codes::STALE_VERSION);
        execute(&mut s, F, ch::RESIGN, &change(2), 0).unwrap();
        assert!(current(&s, &ID).unwrap().resigned);
        assert_eq!(code_of(execute(&mut s, F, ch::CHARTER, &charter(3), 0)), codes::NOT_FOUNDER);
        assert_eq!(code_of(execute(&mut s, OTHER, ch::DISSOLVE, &change(3), 9)), 0x3105);
        execute(&mut s, OTHER, ch::DISSOLVE, &change(3), 10).unwrap();
        assert!(current(&s, &ID).unwrap().dissolved);
        let c = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
        assert_eq!((c.paused, c.founder), (1, F));
        assert_eq!(code_of(execute(&mut s, OTHER, ch::DISSOLVE, &change(4), 11)), codes::TARGET_INACTIVE);
    }
    #[test]
    fn role_takes_effect_next_epoch_and_requires_a_provider_for_runs() {
        let mut s = state();
        execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
        let body = |n, on| Struct(vec![Value::b32(&ID), Uint(n), Bool(on)]);
        assert_eq!(code_of(execute(&mut s, OTHER, ch::RUNNER, &body(0, true), 0)), 0x311c);
        for op in [ch::EXECUTOR, ch::WATCHER] {
            let epoch = BLOCK.time_ms / DAY_MS;
            execute(&mut s, OTHER, op, &body(0, true), 0).unwrap();
            assert!(!active_role(&s, &ID, &OTHER, op, epoch).unwrap());
            assert!(active_role(&s, &ID, &OTHER, op, epoch + 1).unwrap());
            assert_eq!(code_of(execute(&mut s, OTHER, op, &body(0, false), 0)), codes::STALE_VERSION);
            execute(&mut s, OTHER, op, &body(1, false), DAY_MS).unwrap();
            assert!(active_role(&s, &ID, &OTHER, op, epoch + 1).unwrap());
            assert!(!active_role(&s, &ID, &OTHER, op, epoch + 2).unwrap());
        }
    }
    #[test]
    fn malformed_entries_stop_replay() {
        let mut s = state();
        save(&mut s, &key(LIFE, &ID, &[]), &[0; 6]).unwrap();
        assert!(matches!(current(&s, &ID), Err(Fail::Stop(_))));
        assert!(ch::fields(0x1109).is_none());
        assert!(ch::parse(ch::RESIGN, &change(u128::MAX)).is_err());
        assert!(ch::parse(ch::RESIGN, &Struct(vec![])).is_err());
    }
    #[test]
    fn grants_need_a_settled_vote_and_charter_changes_suspend_them() {
        let mut s = state();
        execute(&mut s, F, ch::CHARTER, &charter(0), 0).unwrap();
        let round = BLOCK.time_ms / DAY_MS;
        let network = [8; 32];
        let m = ch::Mandate {
            sequence: 1,
            recipient: [5; 32],
            per_act: 5,
            per_day: 10,
            expires: BLOCK.time_ms + 5 * DAY_MS,
        };
        let grant = |settle| {
            Struct(vec![
                Value::b32(&ID),
                Uint(1),
                Bool(settle),
                Uint(round.into()),
                Uint(1),
                Value::b32(&m.recipient),
                Uint(m.per_act),
                Uint(m.per_day),
                Uint(m.expires.into()),
            ])
        };
        let proposal = ch::Proposal::Mandate(m.clone());
        execute(&mut s, F, ch::MANDATE, &grant(false), 0).unwrap();
        let digest = proposal.digest(&network, &ID, 1, round);
        assert_eq!(code_of(execute(&mut s, F, ch::MANDATE, &grant(true), 0)), 0x311d);
        vote(&mut s, digest);
        execute(&mut s, F, ch::MANDATE, &grant(true), DAY_MS).unwrap();
        assert_eq!(active_mandate(&s, &ID, BLOCK.time_ms + DAY_MS).unwrap(), Some(m.clone()));
        assert_eq!(code_of(execute(&mut s, F, ch::MANDATE, &grant(true), DAY_MS)), 0x311d);
        assert!(active_mandate(&s, &ID, m.expires).unwrap().is_none());
        let amend =
            |settle| Struct(vec![Value::b32(&ID), Uint(1), Bool(settle), Uint(round.into()), Value::b32(&[9; 32])]);
        let p = ch::Proposal::Constitution([9; 32]);
        // Use the next round only after the mandate has settled.
        let new_round = round + 1;
        let mut fields = amend(false);
        let Struct(v) = &mut fields else { unreachable!() };
        v[3] = Uint(new_round.into());
        execute(&mut s, F, ch::CONSTITUTION, &fields, DAY_MS).unwrap();
        vote_at(&mut s, p.digest(&network, &ID, 1, new_round), DAY_MS);
        let Struct(v) = &mut fields else { unreachable!() };
        v[2] = Bool(true);
        execute(&mut s, F, ch::CONSTITUTION, &fields, 2 * DAY_MS).unwrap();
        assert_eq!(current(&s, &ID).unwrap().constitution, [9; 32]);
        assert!(active_mandate(&s, &ID, BLOCK.time_ms + 2 * DAY_MS).unwrap().is_none());
    }
    fn vote(s: &mut State, digest: B32) {
        vote_at(s, digest, 0)
    }
    fn vote_at(s: &mut State, digest: B32, offset: u64) {
        let h = TxHeader {
            rule_version: 19,
            fee_mode: 3,
            key_type: 1,
            principal: OTHER,
            key_id: address_word(&[7; 20]),
            ..TxHeader::default()
        };
        let p = Params::new(Rules::rule19_preview([8; 32]));
        let w = Signer::Wallet { address: [7; 20] };
        let block = crate::params::Block { height: 10, time_ms: BLOCK.time_ms + offset };
        crate::handlers::champion_governance::run(
            s,
            &Cx { block: &block, ..cx(&h, &w, &p) },
            0x1113,
            &Struct(vec![Value::b32(&digest), Uint(1)]),
        )
        .unwrap();
    }
    fn register(s: &mut State, n: u8) -> chain_tx::testing::SessionKey {
        let service = chain_tx::testing::SessionKey::from_seed(&[n; 32]);
        let who = [n; 32];
        let addr = [n; 20];
        let provider = address_word(&addr);
        typed::put(
            s,
            &keys::principal(&who),
            &Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                anchor: addr,
                wallets: 1,
                ..Principal::default()
            },
        )
        .unwrap();
        typed::put(
            s,
            &keys::provider(&provider),
            &Provider {
                version: 1,
                status: ai_ops::status::ACTIVE,
                offers: ai_ops::offer::VM,
                keys: vec![0],
                ..Provider::default()
            },
        )
        .unwrap();
        typed::put(
            s,
            &keys::serving_key(&provider, 0),
            &typed::ServingKey { public_key: service.public_key(), ..Default::default() },
        )
        .unwrap();
        typed::put(
            s,
            &keys::serving_key_owner(&service.public_key()),
            &typed::ServingKeyOwner { provider, key_index: 0 },
        )
        .unwrap();
        for role in [ch::RUNNER, ch::WATCHER] {
            execute(s, who, role, &Struct(vec![Value::b32(&ID), Uint(0), Bool(true)]), 0).unwrap();
        }
        service
    }
    #[test]
    fn draw_is_order_independent_and_excludes_runner() {
        let mut a = state();
        let mut b = state();
        for s in [&mut a, &mut b] {
            execute(s, F, ch::CHARTER, &charter(0), 0).unwrap();
        }
        for n in 11..=14 {
            register(&mut a, n);
        }
        for n in (11..=14).rev() {
            register(&mut b, n);
        }
        let now = BLOCK.time_ms / DAY_MS;
        assert_eq!(a.roots(), b.roots());
        assert!(draw(&a, &ID, ch::RUNNER, now, &[0; 32]).is_err());
        let runner = draw(&a, &ID, ch::RUNNER, now + 1, &[0; 32]).unwrap();
        let auditor = draw(&a, &ID, ch::WATCHER, now + 1, &runner).unwrap();
        assert_ne!(runner, auditor);
        assert_eq!(runner, draw(&b, &ID, ch::RUNNER, now + 1, &[0; 32]).unwrap());
        let k = keys::provider(&address_word(&[runner[0]; 20]));
        let mut p = typed::get::<Provider, _>(&a, &k).unwrap();
        p.status = ai_ops::status::PAUSED;
        typed::put(&mut a, &k, &p).unwrap();
        assert!(draw(&a, &ID, ch::RUNNER, now + 1, &[0; 32]).is_err());
    }
    struct Seats;
    impl crate::consensus::RosterLists for Seats {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(3)
        }
        fn entry(&self, _: u32, i: u32) -> Result<crate::consensus::RosterEntry, ExecError> {
            Ok(crate::consensus::RosterEntry {
                key_id: [i as u8 + 21; 32],
                pubkey: [6; 48],
                weight: 1,
                first: false,
                active: true,
                account: [i as u8 + 21; 32],
            })
        }
    }
    fn bind(s: &mut State, n: u8, champion: bool) {
        let p = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor: [n; 20],
            wallets: 1,
            flags: u8::from(champion),
            ..Principal::default()
        };
        typed::put(s, &keys::principal(&[n; 32]), &p).unwrap();
        typed::put(
            s,
            &keys::address_binding(&p.anchor),
            &typed::AddressBinding { principal_id: [n; 32], via: 1, ..Default::default() },
        )
        .unwrap();
    }
    fn wire(a: &ch::Act) -> Value {
        let digest = a.digest(&[8; 32], &chain_tx::ids::asset_fake6529(), &ID, 1);
        let sig = |id: B32| Value::Bytes(chain_tx::testing::SessionKey::from_seed(&id).sign(&digest).to_vec());
        Struct(vec![
            Value::b32(&ID),
            Uint(1),
            Uint(a.wake.into()),
            Uint(a.index.into()),
            Uint(a.kind.into()),
            Value::b32(&a.recipient),
            Uint(a.amount),
            Value::b32(&a.leaf),
            Value::b32(&a.runner),
            Value::b32(&a.auditor),
            Uint(a.expires.into()),
            Uint(a.mandate.into()),
            Uint(0),
            Uint(0),
            sig(a.runner),
            sig(a.auditor),
        ])
    }
    #[test]
    fn act_needs_a_live_committee_two_verdicts_and_unused_slot() {
        use chain_state::keys::HolderKind;
        use chain_tx::champion_governance::RESHARE;
        let mut s = state();
        let mut body = charter(0);
        let Struct(v) = &mut body else { unreachable!() };
        v[4] = Uint(1);
        let Change::Charter(c) = ch::parse(ch::CHARTER, &body).unwrap().change else { unreachable!() };
        typed::put(
            &mut s,
            &keys::champion(&ID),
            &Champion { founder: F, charter_hash: c.commitment(), daily_out_cap: 30, ..Default::default() },
        )
        .unwrap();
        bind(&mut s, 1, true);
        bind(&mut s, 5, false);
        execute(&mut s, F, ch::CHARTER, &body, 0).unwrap();
        for n in 11..=14 {
            register(&mut s, n);
        }
        let block = crate::params::Block { height: 20, time_ms: BLOCK.time_ms + DAY_MS };
        let now = block.time_ms;
        let epoch = now / DAY_MS;
        let p = Params::new(chain_tx::champion_keys::opened(Rules::rule19_preview([8; 32])));
        for n in 21..=23 {
            bind(&mut s, n, false);
        }
        let day = block.cycle_day().unwrap();
        typed::put(&mut s, &keys::roster(day), &typed::Roster { keys: 3, roster_root: [9; 32], ..Default::default() })
            .unwrap();
        typed::put(&mut s, &keys::champion_release(&ID), &typed::ChampionRelease { time_ms: now - 1, slot: 1 })
            .unwrap();
        let session = chain_tx::testing::SessionKey::from_seed(b"champion fixture");
        let key = session.key_id();
        let grant_id = [42; 32];
        let grant = typed::Capability {
            version: 1,
            grantor: ID,
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: key,
            ops: vec![ch::ACT],
            expires_at: now + DAY_MS,
            status: typed::Capability::ACTIVE,
            accept_mode: 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::capability(&grant_id), &grant).unwrap();
        typed::put(
            &mut s,
            &keys::champion_term_key(&ID, 0),
            &typed::ChampionTermKey { time_ms: now, key_id: key, grant_id },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::session_key(&ID, &key),
            &typed::SessionKey {
                key_type: 2,
                public_key: session.public_key().to_vec(),
                grant_id,
                status: typed::SessionKey::ACTIVE,
                ..Default::default()
            },
        )
        .unwrap();
        let cid = [&[1, 85, 18, 32][..], &[9; 32]].concat();
        typed::put(
            &mut s,
            &keys::champion_store(&ID, 0),
            &typed::ChampionStore { version: 1, cid, size_bytes: 30, updated_ms: now - 10, ..Default::default() },
        )
        .unwrap();
        crate::money::credit(&mut s, HolderKind::Address, &address_word(&[1; 20]), &p.currency_asset, 100).unwrap();
        let h = TxHeader {
            rule_version: 19,
            fee_mode: 3,
            key_type: 2,
            key_id: key,
            auth_ref: grant_id,
            principal: ID,
            expires_at: now + 40,
            ..TxHeader::default()
        };
        let mut request = chain_tx::ops::CapabilityGrant {
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: key,
            grantee_key_type: 2,
            grantee_public_key: session.public_key().to_vec(),
            ops: vec![ch::ACT],
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: now + DAY_MS,
            accept_mode: 1,
        };
        grant_check(&s, &ID, &request, &p.rules).unwrap();
        assert_eq!(code_of(grant_check(&s, &F, &request, &p.rules)), codes::OP_NOT_GRANTED);
        request.ops.push(0x1134);
        assert_eq!(code_of(grant_check(&s, &ID, &request, &p.rules)), codes::OP_NOT_GRANTED);
        request.ops.pop();
        request.grantee_key_type = 1;
        assert_eq!(code_of(grant_check(&s, &ID, &request, &p.rules)), codes::OP_NOT_GRANTED);
        let actor = Signer::SessionKey { key_id: key, grant_id, grant: Box::new(grant.clone()) };
        let context = Cx { block: &block, rosters: &Seats, ..cx(&h, &actor, &p) };
        let runner = draw(&s, &ID, ch::RUNNER, epoch, &[0; 32]).unwrap();
        let auditor = draw(&s, &ID, ch::WATCHER, epoch, &runner).unwrap();
        let mut a = ch::Act {
            wake: epoch,
            index: 0,
            kind: 1,
            recipient: [5; 32],
            amount: 10,
            leaf: memory(&s, &ID).unwrap(),
            runner,
            auditor,
            expires: now + 40,
            mandate: 0,
        };
        let apply = |s: &mut State, b: &Value| run(s, &context, ch::ACT, b);
        assert_eq!(code_of(apply(&mut s, &wire(&a))), codes::NOT_RELEASED);
        for n in 21..=23 {
            let w = Signer::Wallet { address: [n; 20] };
            let h = TxHeader {
                rule_version: 19,
                fee_mode: 3,
                key_type: 1,
                key_id: address_word(&[n; 20]),
                principal: [n; 32],
                ..Default::default()
            };
            let req = Struct(vec![
                Value::b32(&ID),
                Uint(0),
                Uint(1),
                Uint(day.into()),
                Value::b32(&key),
                Value::b32(&[99; 32]),
            ]);
            let outcome = crate::handlers::champion_governance::run(
                &mut s,
                &Cx { block: &block, rosters: &Seats, ..cx(&h, &w, &p) },
                RESHARE,
                &req,
            );
            if n == 23 {
                assert_eq!(code_of(outcome), codes::FIELD_RULE);
            } else {
                outcome.unwrap();
            }
        }
        let value = wire(&a);
        assert!(ch::check(ch::ACT, &value, &TxHeader { key_type: 1, ..h.clone() }, &p.rules).is_err());
        assert!(ch::check(ch::ACT, &value, &TxHeader { rule_version: 18, ..h.clone() }, &p.rules).is_err());
        assert!(ch::check(ch::ACT, &value, &TxHeader { fee_mode: 2, ..h.clone() }, &p.rules).is_err());
        assert!(ch::check(ch::ACT, &value, &TxHeader { principal: F, ..h.clone() }, &p.rules).is_err());
        let mut denied = grant.clone();
        denied.status = typed::Capability::REVOKED;
        typed::put(&mut s, &keys::capability(&grant_id), &denied).unwrap();
        assert_eq!(code_of(apply(&mut s, &value)), codes::GRANT_INACTIVE);
        typed::put(&mut s, &keys::capability(&grant_id), &grant).unwrap();
        let mut revoked = typed::get::<typed::SessionKey, _>(&s, &keys::session_key(&ID, &key)).unwrap();
        revoked.status = typed::SessionKey::REVOKED;
        typed::put(&mut s, &keys::session_key(&ID, &key), &revoked).unwrap();
        assert_eq!(code_of(admission(&s, &h, &p.rules, now)), codes::KEY_REVOKED);
        revoked.status = typed::SessionKey::ACTIVE;
        typed::put(&mut s, &keys::session_key(&ID, &key), &revoked).unwrap();
        let mut next = p.rules.clone();
        next.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        let newer = TxHeader { rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..h.clone() };
        assert!(ch::check(ch::ACT, &value, &newer, &next).is_ok());
        assert!(admission(&s, &newer, &next, now).is_ok());
        assert!(admission(&s, &newer, &p.rules, now).is_err());
        // Force the same test instant and an otherwise acceptable session.
        // Even if an outer envelope is re-signed, the old verdicts cannot spend a different asset.
        next.currency_asset = chain_tx::ids::asset_6529();
        let switched = Params::new(next);
        let after_switch = Cx { header: &newer, params: &switched, ..context };
        let preserved = s.roots();
        assert_eq!(code_of(run(&mut s, &after_switch, ch::ACT, &value)), 0x3112);
        assert_eq!(s.roots(), preserved);
        assert_eq!(
            code_of(admission(&s, &h, &p.rules, now + chain_tx::champion_keys::CHAMPION_TERM_MS)),
            codes::TERM_CLOSED
        );
        use crate::handlers::ai_payments::{put_bond, Bond};
        let service = address_word(&[a.auditor[0]; 20]);
        for bad in [
            Bond { status: 2, ..Default::default() },
            Bond { bond: 1, bond_required: 2, ..Default::default() },
            Bond { suspended_until: now + 1, ..Default::default() },
        ] {
            put_bond(&mut s, &service, &p.currency_asset, &bad).unwrap();
            let before = s.roots();
            assert_eq!(code_of(apply(&mut s, &wire(&a))), 0x311c);
            assert_eq!(before, s.roots());
        }
        put_bond(
            &mut s,
            &service,
            &p.currency_asset,
            &Bond { status: 1, bond: 2, bond_required: 2, suspended_until: now, ..Default::default() },
        )
        .unwrap();
        let before = s.roots();
        let mut invalid = wire(&a);
        let Struct(v) = &mut invalid else { unreachable!() };
        v[15] = Value::Bytes(vec![0; 64]);
        assert_eq!(code_of(apply(&mut s, &invalid)), codes::FIELD_RULE);
        let Struct(v) = &mut invalid else { unreachable!() };
        v[15] = Value::Bytes(vec![0x87; 64]);
        assert_eq!(code_of(apply(&mut s, &invalid)), 0x3112);
        a.amount = 11;
        assert_eq!(code_of(apply(&mut s, &wire(&a))), 0x3115);
        a.amount = 10;
        a.leaf = [1; 32];
        assert_eq!(code_of(apply(&mut s, &wire(&a))), 0x3117);
        a.leaf = memory(&s, &ID).unwrap();
        assert_eq!(before, s.roots());
        apply(&mut s, &wire(&a)).unwrap();
        assert_eq!(
            latest_wake(&s, &ID).unwrap().unwrap().digest,
            a.digest(&[8; 32], &chain_tx::ids::asset_fake6529(), &ID, 1)
        );
        assert_eq!(code_of(apply(&mut s, &wire(&a))), 0x3118);
        a.index = 1;
        let pending = wire(&a);
        ch::check(ch::ACT, &pending, &h, &p.rules).unwrap();
        admission(&s, &h, &p.rules, now).unwrap();
        let wake = |state: &State| {
            let last = latest_wake(state, &ID).unwrap().unwrap();
            (last.wake, last.index, last.version, last.leaf, last.digest)
        };
        let previous = wake(&s);
        let original = s.roots();
        let store_key = keys::champion_store(&ID, 0);
        // Read the same pending act against two synthetic prestates.
        // Isolate each input to memory from store publication rules.
        for change_version in [true, false] {
            let mut changed = s.fork();
            let mut saved = typed::get::<typed::ChampionStore, _>(&changed, &store_key).unwrap();
            if change_version {
                saved.version += 1;
            } else {
                *saved.cid.last_mut().unwrap() ^= 1;
            }
            typed::put(&mut changed, &store_key, &saved).unwrap();
            assert_ne!(memory(&changed, &ID).unwrap(), a.leaf);
            let changed_roots = changed.roots();
            assert_ne!(changed_roots, original);
            assert_eq!(apply(&mut changed, &pending), Err(Fail::field(0x3117, 8)));
            assert_eq!(changed.roots(), changed_roots);
            assert_eq!(wake(&changed), previous);
        }
        assert_eq!(s.roots(), original);
        assert_eq!(wake(&s), previous);
        apply(&mut s, &pending).unwrap();
        assert_eq!(wake(&s).1, 1);
        a.index = 2;
        assert_eq!(code_of(apply(&mut s, &wire(&a))), 0x3116);
        for (n, amount) in [(1, 80), (5, 20)] {
            assert_eq!(
                crate::money::balance(&s, HolderKind::Address, &address_word(&[n; 20]), &p.currency_asset).unwrap(),
                amount
            );
        }
    }
}

pub(crate) mod vote_terms;
