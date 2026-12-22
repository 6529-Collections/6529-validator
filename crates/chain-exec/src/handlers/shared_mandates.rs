// Private 110D v2. A SHARED mandate has one issuer and one payment
// target. It never consults a Group H vote, grants access to the account's
// treasury or converts pre-existing claims.
use super::{champion_lifecycle::amendments, shared_issuer, Cx};
use crate::{error::Fail, Env};
use chain_state::{
    records::AccessError,
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes,
    hash::{keccak256_parts, B32, ZERO32},
};

const FAMILY: u16 = 0xe17c;
const FORMAT: u8 = 1;
const HIRE: u8 = 1;
const DISMISS: u8 = 2;
const END: usize = 174;
const HIRE_LEN: usize = 334;

fn invalid() -> Fail {
    Fail::field(codes::FIELD_RULE, 1)
}
fn denied() -> Fail {
    Fail::field(0x311d, 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    version: u32,
    protected: u32,
    charter: B32,
    asset: B32,
    recipient: B32,
    per_act: u128,
    per_day: u128,
    fee_cap: u128,
    expires: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Action {
    pub account: B32,
    pub network: B32,
    pub champion: B32,
    pub policy_seq: u64,
    pub policy_hash: B32,
    pub sequence: u32,
    pub prior: B32,
    pub revoke: bool,
    limits: Option<Limits>,
}

fn take<const N: usize>(s: &mut &[u8]) -> Result<[u8; N], Fail> {
    let (bytes, rest) = s.split_at_checked(N).ok_or_else(invalid)?;
    *s = rest;
    bytes.try_into().map_err(|_| invalid())
}

pub(crate) fn parse_action(raw: &[u8]) -> Result<Action, Fail> {
    if !matches!(raw.len(), END | HIRE_LEN) || raw[0] != FORMAT {
        return Err(invalid());
    }
    let revoke = match (raw[1], raw.len()) {
        (HIRE, HIRE_LEN) => false,
        (DISMISS, END) => true,
        _ => return Err(invalid()),
    };
    let mut input = &raw[2..];
    let network = take(&mut input)?;
    let account = take(&mut input)?;
    let champion = take(&mut input)?;
    let policy_seq = u64::from_be_bytes(take(&mut input)?);
    let policy_hash = take(&mut input)?;
    let sequence = u32::from_be_bytes(take(&mut input)?);
    let prior = take(&mut input)?;
    if [network, account, champion, policy_hash].contains(&ZERO32)
        || account == champion
        || sequence == 0
        || (sequence == 1) != (prior == ZERO32)
        || (revoke && sequence == 1)
    {
        return Err(invalid());
    }
    let limits = if revoke {
        None
    } else {
        let x = Limits {
            version: u32::from_be_bytes(take(&mut input)?),
            protected: u32::from_be_bytes(take(&mut input)?),
            charter: take(&mut input)?,
            asset: take(&mut input)?,
            recipient: take(&mut input)?,
            per_act: u128::from_be_bytes(take(&mut input)?),
            per_day: u128::from_be_bytes(take(&mut input)?),
            fee_cap: u128::from_be_bytes(take(&mut input)?),
            expires: u64::from_be_bytes(take(&mut input)?),
        };
        if x.protected == 0
            || x.protected > x.version
            || [x.charter, x.asset, x.recipient].contains(&ZERO32)
            || x.recipient == champion
            || x.per_act == 0
            || x.per_act > x.per_day
            || x.expires == 0
        {
            return Err(invalid());
        }
        Some(x)
    };
    if !input.is_empty() {
        return Err(invalid());
    }
    Ok(Action { account, network, champion, policy_seq, policy_hash, sequence, prior, revoke, limits })
}

impl Action {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HIRE_LEN);
        out.extend([FORMAT, if self.revoke { DISMISS } else { HIRE }]);
        out.extend(self.network);
        out.extend(self.account);
        out.extend(self.champion);
        out.extend(self.policy_seq.to_be_bytes());
        out.extend(self.policy_hash);
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.prior);
        if let Some(x) = self.limits {
            out.extend(x.version.to_be_bytes());
            out.extend(x.protected.to_be_bytes());
            out.extend(x.charter);
            out.extend(x.asset);
            out.extend(x.recipient);
            out.extend(x.per_act.to_be_bytes());
            out.extend(x.per_day.to_be_bytes());
            out.extend(x.fee_cap.to_be_bytes());
            out.extend(x.expires.to_be_bytes());
        }
        out
    }
}

fn corrupt() -> Fail {
    crate::error::ExecError::Invariant("invalid Champion SHARED authorization record").into()
}

fn key(id: &B32, seq: Option<u32>) -> Vec<u8> {
    let mut k = FAMILY.to_be_bytes().to_vec();
    k.push(u8::from(seq.is_some()));
    k.extend(*id);
    if let Some(n) = seq {
        k.extend(n.to_be_bytes());
    }
    k
}

fn header() -> Vec<u8> {
    [&FAMILY.to_be_bytes()[..], &[0, 1]].concat()
}

fn stamp(data: &[u8]) -> B32 {
    keccak256_parts(&[b"6529/champion/shared-mandate/receipt/v1", data])
}

#[derive(Debug)]
struct Current {
    digest: B32,
    action: Action,
    at: u64,
}

fn current(s: &dyn StateView, id: &B32) -> Result<Option<Current>, Fail> {
    let Some(top) = s.get(&key(id, None)).map_err(AccessError::State)? else { return Ok(None) };
    if top.len() != 40 || !top.starts_with(&header()) {
        return Err(corrupt());
    }
    let mut p = &top[4..];
    let seq = u32::from_be_bytes(take(&mut p)?);
    let digest = take(&mut p)?;
    if seq == 0 || digest == ZERO32 {
        return Err(corrupt());
    }
    let row = s.get(&key(id, Some(seq))).map_err(AccessError::State)?.ok_or_else(corrupt)?;
    if !matches!(row.len(), 250 | 410) || !row.starts_with(&header()) || stamp(&row) != digest {
        return Err(corrupt());
    }
    let mut bytes = &row[4..];
    let decision: B32 = take(&mut bytes)?;
    let execution: B32 = take(&mut bytes)?;
    let at = u64::from_be_bytes(take(&mut bytes)?);
    let action = parse_action(bytes).map_err(|_| corrupt())?;
    if decision == ZERO32 || execution == ZERO32 || action.sequence != seq || action.champion != *id {
        return Err(corrupt());
    }
    Ok(Some(Current { digest, action, at }))
}

fn next(s: &dyn StateView, a: &Action, now: u64) -> Result<(), Fail> {
    match current(s, &a.champion)? {
        None if a.sequence == 1 && a.prior == ZERO32 && !a.revoke => {}
        Some(old)
            if old.action.account == a.account
                && old.action.network == a.network
                && old.action.sequence.checked_add(1) == Some(a.sequence)
                && old.digest == a.prior
                && old.at <= now
                && !(a.revoke && old.action.revoke) => {}
        _ => return Err(denied()),
    }
    if s.get(&key(&a.champion, Some(a.sequence))).map_err(AccessError::State)?.is_some() {
        return Err(corrupt());
    }
    Ok(())
}

// The receipt remains immutable across renewal and dismissal. No funded
// balances, holds, claimants or historical obligations change here.
fn retain(s: &mut dyn StateWrite, a: &Action, decision: B32, execution: B32, now: u64) -> Result<(), Fail> {
    let canonical = a.encode();
    if decision == ZERO32 || execution == ZERO32 || *a != parse_action(&canonical)? {
        return Err(denied());
    }
    next(s, a, now)?;
    let mut row = header();
    row.extend(decision);
    row.extend(execution);
    row.extend(now.to_be_bytes());
    row.extend(canonical);
    let mut top = header();
    top.extend(a.sequence.to_be_bytes());
    top.extend(stamp(&row));
    s.set(&key(&a.champion, Some(a.sequence)), row).map_err(AccessError::State)?;
    s.set(&key(&a.champion, None), top).map_err(AccessError::State)?;
    Ok(())
}

/// Prior explicit opt-in. A different account, asset, recipient or set
/// of principal caps requires a different document before creation.
pub(crate) fn account_document(
    network: &B32,
    founder: &B32,
    account: &B32,
    asset: &B32,
    recipient: &B32,
    per_act: u128,
    per_day: u128,
) -> Result<B32, Fail> {
    if [*network, *founder, *account, *asset, *recipient].contains(&ZERO32) || per_act == 0 || per_act > per_day {
        return Err(invalid());
    }
    Ok(keccak256_parts(&[
        b"6529/champion/shared-payment-policy/v1",
        network,
        founder,
        &[2],
        account,
        asset,
        &1u16.to_be_bytes(),
        &[0],
        recipient,
        &per_act.to_be_bytes(),
        &per_day.to_be_bytes(),
    ]))
}

fn opt_in(s: &dyn StateView, a: &Action, x: &Limits, issuing: bool) -> Result<(u128, u128), Fail> {
    let (protected, founder, life) = amendments::payment_terms(s, &a.champion)?;
    let c = &life.rules;
    if life.resigned
        || life.dissolved
        || !c.valid()
        || c.kind != 4
        || c.recipient != x.recipient
        || a.champion == founder
        || protected != x.protected
        || life.version < x.version
        || (issuing && life.version != x.version)
        || (life.version == x.version && life.charter != x.charter)
        || c.document
            != account_document(&a.network, &founder, &a.account, &x.asset, &x.recipient, c.per_act, c.per_day)?
    {
        return Err(denied());
    }
    Ok((c.per_act, c.per_day))
}

// Suspended Champions cannot start or renew a role. Dismissal
// deliberately does not depend on the Champion remaining active.
fn may_hire(s: &dyn StateWrite, id: &B32, now: u64) -> Result<(), Fail> {
    use crate::typed::{self, Champion, Principal};
    use chain_state::keys;

    let actor: Principal = typed::get(s, &keys::principal(id))?;
    let rec: Champion = typed::get(s, &keys::champion(id))?;
    if !actor.is_champion()
        || actor.status != Principal::ACTIVE
        || rec.paused != 0
        || rec.frozen_at(now)
        || super::champion_governance::frozen(s, id, now)?
    {
        return Err(denied());
    }
    Ok(())
}

/// Only the issuer can construct Authority. It checks the current account
/// policy for this exact accepted action before entering the same overlay.
pub(crate) fn settle(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    action: &Action,
    decision: shared_issuer::Authority<'_>,
) -> Result<(), Fail> {
    if !decision.authorizes(cx, action) || cx.params.rules.network_id != action.network {
        return Err(denied());
    }
    let now = cx.block.time_ms;
    if let Some(x) = &action.limits {
        if x.asset != cx.params.currency_asset || now >= x.expires {
            return Err(denied());
        }
        may_hire(s, &action.champion, now)?;
        opt_in(s, action, x, true)?;
    }
    // A suspension or expiry must not strand dismissal. The authority
    // above is always the current policy of the same original account.
    retain(s, action, decision.decision(), *cx.tx_id, now)
}

// Check the accepted parent and the current state independently. A new
// grant in the current block cannot retroactively support a payment.
pub(crate) fn bound_account(
    (parent, current_state): (&dyn StateView, &dyn StateView),
    id: &B32,
    network: &B32,
    asset: &B32,
    recipient: &B32,
    sequence: u32,
    now: u64,
) -> Result<B32, Fail> {
    let a = current(parent, id)?.ok_or_else(denied)?;
    let b = current(current_state, id)?.ok_or_else(denied)?;
    let limits = a.action.limits.ok_or_else(denied)?;
    if a.digest != b.digest
        || a.action.sequence != sequence
        || a.action.network != *network
        || limits.asset != *asset
        || limits.recipient != *recipient
        || now < a.at
        || now >= limits.expires
    {
        return Err(denied());
    }
    Ok(a.action.account)
}

fn within(grant: &Limits, principal: (u128, u128), amount: u128, total: u128, fee: u128, daily_fees: u128) -> bool {
    amount > 0
        && total >= amount
        && daily_fees >= fee
        && amount <= principal.0
        && total <= principal.1
        && (grant.fee_cap == 0 || fee <= grant.fee_cap)
        && amount.checked_add(fee).is_some_and(|v| v <= grant.per_act)
        && total.checked_add(daily_fees).is_some_and(|v| v <= grant.per_day)
}

pub(crate) struct PaymentTotals {
    pub amount: u128,
    pub total: u128,
    pub fee: u128,
    pub daily_fees: u128,
}

/// The fee and daily totals are supplied by the transaction's checked
/// accounting step, including this reservation. No funds move here.
pub(crate) fn payment(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    recipient: &B32,
    asset: &B32,
    sequence: u32,
    totals: PaymentTotals,
) -> Result<(), Fail> {
    let PaymentTotals { amount, total, fee, daily_fees } = totals;
    let row = current(s, id)?.ok_or_else(denied)?;
    let a = &row.action;
    let x = a.limits.as_ref().ok_or_else(denied)?;
    let now = cx.block.time_ms;
    if a.network != cx.params.rules.network_id
        || a.sequence != sequence
        || x.asset != *asset
        || x.asset != cx.params.currency_asset
        || x.recipient != *recipient
        || now < row.at
        || now >= x.expires
    {
        return Err(denied());
    }
    let principal = opt_in(s, a, x, false)?;
    if !within(x, principal, amount, total, fee, daily_fees) {
        return Err(denied());
    }
    cx.meter.add(super::proposal::policy_read_of(s, &a.account)?)?;
    let env = Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
    if shared_issuer::effective_policy(s, &env, &a.account)? != (a.policy_seq, a.policy_hash) {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
