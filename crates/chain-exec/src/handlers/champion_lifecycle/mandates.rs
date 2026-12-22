//! A mandate comes from an organization's settled decision. The champion's
//! own votes and the founder's keys cannot issue or renew it.
use super::{corrupt, current, key, read, typed, Champion, Fail, Life, Principal, HISTORY};
use chain_state::{
    keys::{self, family},
    records::{self, AccessError},
    state::StateWrite,
};
use chain_tx::{
    champion_lifecycle::MANDATE,
    champions::DAY_MS,
    hash::{keccak256_parts, B32, ZERO32},
    ids::NETWORK_ID_CHAIN_1,
    ops::code::BALANCE_TRANSFER,
    schema::Value,
};

// The organization writes the latest final decision. There is no writer
// for this handoff in the Champion handlers.
const GRANT_SOURCE: u16 = 0xe15b;
const EXECUTIVE: u8 = 4;
const PAYMENT: u16 = 1;
// Header, scalars and six list lengths, then each target and verb,
// counterparty, kind and limit, and revoker.
#[cfg(test)]
const MAX_RECORD: usize = 392 + 16 * (34 + 32 + 18 + 32);

fn denied() -> Fail {
    Fail::field(0x311d, 1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    network: B32,
    organization: B32,
    decision: B32,
    sequence: u32,
    settled_ms: u64,
    version: u32,
    protected: u32,
    charter: B32,
    asset: B32,
    actions: Vec<(B32, u16)>,
    per_act: u128,
    per_period: u128,
    period_ms: u64,
    counterparties: Vec<B32>,
    kinds: Vec<(u16, u128)>,
    member_ceiling: u128,
    model: B32,
    second: B32,
    second_model: B32,
    report_ms: u64,
    fee: u128,
    expires: u64,
    revokers: Vec<B32>,
}

fn bounded<T>(values: &[T]) -> bool {
    (1..=16).contains(&values.len())
}

fn principals(list: &[B32]) -> bool {
    bounded(list) && list[0] != ZERO32 && list.windows(2).all(|pair| pair[0] < pair[1])
}

impl Grant {
    fn valid(&self, id: &B32) -> bool {
        let dual = (self.second == ZERO32 && self.second_model == ZERO32)
            || (self.second != ZERO32
                && self.second != *id
                && self.second_model != ZERO32
                && self.second_model != self.model);
        self.network == NETWORK_ID_CHAIN_1
            && *id != ZERO32
            && self.organization != *id
            && ![self.organization, self.decision, self.charter, self.asset, self.model].contains(&ZERO32)
            && self.sequence != 0
            && self.protected != 0
            && self.protected <= self.version
            && self.settled_ms > 0
            && self.settled_ms < self.expires
            && bounded(&self.actions)
            && self.actions.iter().all(|(target, verb)| *target != ZERO32 && *verb != 0)
            && self.actions.windows(2).all(|pair| pair[0] < pair[1])
            && self.per_act > 0
            && self.per_act <= self.per_period
            && self.period_ms != 0
            && principals(&self.counterparties)
            && bounded(&self.kinds)
            && self.kinds.iter().all(|(kind, cap)| *kind != 0 && *cap != 0 && *cap <= self.per_act)
            && self.kinds.windows(2).all(|pair| pair[0].0 < pair[1].0)
            && self.member_ceiling <= self.per_period
            && dual
            && self.report_ms != 0
            && self.fee <= self.per_act
            && principals(&self.revokers)
    }

    #[cfg(test)]
    fn fields(&self) -> Vec<Value> {
        use Value::{List as list, Uint as n};
        let word = Value::b32;
        vec![
            word(&self.network),
            word(&self.organization),
            word(&self.decision),
            n(self.sequence.into()),
            n(self.settled_ms.into()),
            n(self.version.into()),
            n(self.protected.into()),
            word(&self.charter),
            word(&self.asset),
            list(self.actions.iter().map(|(target, _)| word(target)).collect()),
            list(self.actions.iter().map(|(_, verb)| n((*verb).into())).collect()),
            n(self.per_act),
            n(self.per_period),
            n(self.period_ms.into()),
            list(self.counterparties.iter().map(word).collect()),
            list(self.kinds.iter().map(|(kind, _)| n((*kind).into())).collect()),
            list(self.kinds.iter().map(|(_, limit)| n(*limit)).collect()),
            n(self.member_ceiling),
            word(&self.model),
            word(&self.second),
            word(&self.second_model),
            n(self.report_ms.into()),
            n(self.fee),
            n(self.expires.into()),
            list(self.revokers.iter().map(word).collect()),
        ]
    }

    fn parse(fields: &[Value]) -> Option<Self> {
        if fields.len() != 25 {
            return None;
        }
        let word = |i: usize| fields[i].as_b32();
        let num = |i: usize| fields[i].as_uint();
        let words = |i: usize| fields[i].as_list()?.iter().map(Value::as_b32).collect::<Option<Vec<_>>>();
        let codes = |i: usize| {
            fields[i].as_list()?.iter().map(|v| u16::try_from(v.as_uint()?).ok()).collect::<Option<Vec<_>>>()
        };
        let targets = words(9)?;
        let verbs = codes(10)?;
        let kinds = codes(15)?;
        let limits = fields[16].as_list()?.iter().map(Value::as_uint).collect::<Option<Vec<_>>>()?;
        if targets.len() != verbs.len() || kinds.len() != limits.len() {
            return None;
        }
        Some(Self {
            network: word(0)?,
            organization: word(1)?,
            decision: word(2)?,
            sequence: num(3)?.try_into().ok()?,
            settled_ms: num(4)?.try_into().ok()?,
            version: num(5)?.try_into().ok()?,
            protected: num(6)?.try_into().ok()?,
            charter: word(7)?,
            asset: word(8)?,
            actions: targets.into_iter().zip(verbs).collect(),
            per_act: num(11)?,
            per_period: num(12)?,
            period_ms: num(13)?.try_into().ok()?,
            counterparties: words(14)?,
            kinds: kinds.into_iter().zip(limits).collect(),
            member_ceiling: num(17)?,
            model: word(18)?,
            second: word(19)?,
            second_model: word(20)?,
            report_ms: num(21)?.try_into().ok()?,
            fee: num(22)?,
            expires: num(23)?.try_into().ok()?,
            revokers: words(24)?,
        })
    }

    fn final_decision(&self, id: &B32, wire: &[u8]) -> Vec<u8> {
        let mut out = MANDATE.to_be_bytes().to_vec();
        out.extend(self.network);
        out.extend(*id);
        out.extend(self.organization);
        out.extend(self.decision);
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.settled_ms.to_be_bytes());
        out.extend(keccak256_parts(&[b"6529/organization/mandate/v1", &keys::mandate(id), wire]));
        out
    }

    fn confirmed(&self, s: &dyn StateWrite, id: &B32, wire: &[u8]) -> Result<bool, Fail> {
        let decision = read(s, &key(GRANT_SOURCE, id, &[]))?;
        Ok(decision == Some(self.final_decision(id, wire)))
    }

    fn eligible(&self, life: &Life, now: u64) -> bool {
        self.settled_ms <= now
            && now < self.expires
            && self.per_act <= life.rules.per_act
            && (self.period_ms != DAY_MS || self.per_period <= life.rules.per_day)
            && self.counterparties.contains(&life.rules.recipient)
    }
}

fn stored(s: &dyn StateWrite, id: &B32) -> Result<Option<(Grant, Vec<u8>)>, Fail> {
    let k = keys::mandate(id);
    let Some(raw) = s.get(&k).map_err(AccessError::State)? else { return Ok(None) };
    let fields = records::decode_value_at(&k, &raw).map_err(AccessError::from)?;
    let grant = Grant::parse(&fields).filter(|g| g.valid(id)).ok_or_else(corrupt)?;
    Ok(Some((grant, raw)))
}

// A post limit can change without suspending a role. The protected
// revision advances even if the old protected fields are later restored.
fn executive(s: &dyn StateWrite, id: &B32, now: u64) -> Result<Option<(Life, u32)>, Fail> {
    let p: Principal = typed::get(s, &keys::principal(id))?;
    let record: Champion = typed::get(s, &keys::champion(id))?;
    let life = current(s, id)?;
    if !p.is_champion()
        || p.status != Principal::ACTIVE
        || life.rules.kind != EXECUTIVE
        || life.dissolved
        || life.version == 0
        || record.founder == ZERO32
        || record.charter_hash != life.charter
        || record.paused != 0
        || record.frozen_at(now)
        || super::super::champion_governance::frozen(s, id, now)?
    {
        return Ok(None);
    }
    let revision = super::amendments::mandate_version(s, id)?;
    if revision == 0 || revision > life.version {
        return Err(corrupt());
    }
    Ok(Some((life, revision)))
}

/// Apply the approved fields exactly once. The settled source and all
/// previous terms are checked before the single state write.
#[cfg(test)]
pub(crate) fn install(s: &mut dyn StateWrite, id: &B32, now: u64, wire: &[u8]) -> Result<(), Fail> {
    if wire.len() > MAX_RECORD {
        return Err(denied());
    }
    let fields = records::decode_value(family::MANDATE, wire).map_err(|_| denied())?;
    let grant = Grant::parse(&fields).filter(|g| g.valid(id)).ok_or_else(denied)?;
    let bytes = records::encode_value(family::MANDATE, grant.fields()).map_err(|_| denied())?;
    if bytes != wire || !grant.confirmed(s, id, wire)? {
        return Err(denied());
    }
    let (life, revision) = executive(s, id, now)?.ok_or_else(denied)?;
    if grant.charter != life.charter
        || grant.version != life.version
        || grant.protected != revision
        || !grant.eligible(&life, now)
    {
        return Err(denied());
    }
    match stored(s, id)? {
        None if grant.sequence == 1 => {}
        Some((old, _))
            if old.organization == grant.organization
                && old.sequence.checked_add(1) == Some(grant.sequence)
                && old.decision != grant.decision
                && old.settled_ms <= grant.settled_ms
                && old.version <= grant.version
                && old.protected <= grant.protected => {}
        _ => return Err(denied()),
    }
    records::write(s, &keys::mandate(id), fields)?;
    Ok(())
}

/// Expiry or suspension leaves the issued record in place. Missing or
/// superseded organization evidence cannot grant authority.
pub(crate) fn active(s: &dyn StateWrite, id: &B32, now: u64) -> Result<Option<Grant>, Fail> {
    let Some((grant, raw)) = stored(s, id)? else { return Ok(None) };
    if !grant.confirmed(s, id, &raw)? {
        return Ok(None);
    }
    let Some((life, revision)) = executive(s, id, now)? else { return Ok(None) };
    if revision != grant.protected || life.version < grant.version || !grant.eligible(&life, now) {
        return Ok(None);
    }
    let original = read(s, &key(HISTORY, id, &grant.version.to_be_bytes()))?.ok_or_else(corrupt)?;
    let issued = Life::decode(&original)?;
    if issued.version != grant.version || issued.charter != grant.charter {
        return Err(corrupt());
    }
    Ok(Some(grant))
}

/// Check the mandate portion of an ordinary daily payment. The caller
/// still checks authorization, the committee, the charter and the spend log.
#[allow(clippy::too_many_arguments)]
pub(crate) fn payment(
    s: &dyn StateWrite,
    id: &B32,
    now: u64,
    recipient: &B32,
    asset: &B32,
    amount: u128,
    total: u128,
    fee: u128,
    sequence: u32,
    daily_fees: u128,
) -> Result<(), Fail> {
    let g = active(s, id, now)?.ok_or_else(denied)?;
    let Some((_, limit)) = g.kinds.iter().find(|(kind, _)| *kind == PAYMENT) else {
        return Err(denied());
    };
    // The spend and fee histories each include this action. Their writer
    // must prove both totals before calling, including prior charged fees.
    let gross = amount.checked_add(fee).ok_or_else(denied)?;
    let daily = total.checked_add(daily_fees).ok_or_else(denied)?;
    if g.sequence != sequence
        || g.asset != *asset
        || g.period_ms != DAY_MS
        || !g.actions.contains(&(*recipient, BALANCE_TRANSFER))
        || !g.counterparties.contains(recipient)
        || amount == 0
        || gross > g.per_act
        || gross > *limit
        || gross > g.member_ceiling
        || total < amount
        || fee != g.fee
        || daily_fees < fee
        || daily > g.per_period
        || g.second != ZERO32
        || now - g.settled_ms >= g.report_ms
    {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
