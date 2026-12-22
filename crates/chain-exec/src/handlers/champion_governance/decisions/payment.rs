//! Only the existing payment form has an executable payload. The committee
//! attests to its choices. Check each one against the Champion's own terms
//! before it can go on a ballot, then check the selected payment again.
use super::*;
#[cfg(test)]
use crate::handlers::champion_lifecycle::service;
use crate::{
    handlers::{champion_governance as gov, champion_lifecycle as life},
    money,
    typed::{self, Champion, Principal},
};
use chain_state::keys::{self, HolderKind};
use chain_tx::{champions::DAY_MS, hash::address_word};

pub(super) fn body(r: &Request, p: &Payment) -> lifecycle::Act {
    lifecycle::Act {
        wake: r.wake,
        index: r.index,
        kind: 1,
        recipient: p.recipient,
        amount: p.amount,
        mandate: p.mandate,
        leaf: r.leaf,
        runner: r.runner,
        auditor: r.auditor,
        expires: r.expires,
    }
}

fn identifier(a: &Action, p: &Payment) -> B32 {
    let r = &a.request;
    body(r, p).digest(&r.network, &a.asset, &r.champion, r.version)
}

pub(super) fn choices(a: &Action, ballot: Option<&Ballot>) -> Result<(), Fail> {
    require((1..=8).contains(&a.payments.len()), codes::FIELD_RULE)?;
    let proposed = match ballot {
        Some(b) if b.mode == 3 => b.candidates.as_slice(),
        _ => std::slice::from_ref(&a.request.digest),
    };
    require(
        a.payments.len() == proposed.len() && a.payments.iter().zip(proposed).all(|(p, d)| identifier(a, p) == *d),
        codes::FIELD_RULE,
    )
}

fn settled(r: &Request) -> Vec<u8> {
    KeyBuilder::new(0xe155).b32(&r.champion).u64(r.wake).u16(r.index).build()
}

fn spend(r: &Request) -> Vec<u8> {
    KeyBuilder::new(0xe156).b32(&r.champion).u64(r.wake).build()
}

pub(super) struct Valid {
    #[cfg(test)]
    cap: Champion,
    sender: [u8; 20],
    recipient: [u8; 20],
    total: u128,
}

#[cfg(test)]
fn validate(s: &dyn StateWrite, env: &Env<'_>, a: &Action, p: &Payment) -> Result<Valid, Fail> {
    validate_using(s, env, a, p, Funding::Quoted)
}

#[derive(Clone, Copy)]
enum Funding<'a, 'r> {
    #[cfg(test)]
    Quoted,
    Direct {
        cx: &'a Cx<'r>,
        spent: u128,
        fees: u128,
        reserve: u128,
    },
}

// Only the V3 preflight supplies this option after checking the exact
// committee-approved decision, current terms and prior daily records.
pub(super) fn direct(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    env: &Env<'_>,
    a: &Action,
    spent: u128,
    fees: u128,
    reserve: u128,
) -> Result<Valid, Fail> {
    let [p] = a.payments.as_slice() else { return Err(invariant()) };
    require(
        a.charge.budget == ZERO32 && a.charge.quote == ZERO32 && reserve > 0 && reserve <= a.charge.amount,
        codes::FIELD_RULE,
    )?;
    validate_using(s, env, a, p, Funding::Direct { cx, spent, fees, reserve })
}

fn validate_using(
    s: &dyn StateWrite,
    env: &Env<'_>,
    a: &Action,
    p: &Payment,
    funding: Funding<'_, '_>,
) -> Result<Valid, Fail> {
    let r = &a.request;
    let id = &r.champion;
    let now = env.block.time_ms;
    require(a.asset == env.params.currency_asset && r.network == env.params.network_id, codes::FIELD_RULE)?;
    let rec = typed::get::<Champion, _>(s, &keys::champion(id))?;
    let current = life::current(s, id)?;
    require(!rec.frozen_at(now) && !frozen(s, id, now)?, 0x3108)?;
    let live = crate::levels::inputs_now(s, env.tdh, id)?;
    require(!chain_tx::champions::score_negative(live.rep, live.tdh), 0x3108)?;
    require(!current.dissolved && current.version > 0 && rec.paused == 0, 0x3109)?;
    require(!gov::paused(s, id, 1, now)?, 0x3124)?;
    if current.charter != rec.charter_hash {
        return Err(invariant());
    }
    require(current.version == r.version, codes::STALE_VERSION)?;
    require(now / DAY_MS == r.wake && now < r.expires, 0x3120)?;
    require(r.leaf == life::memory(s, id)?, 0x3117)?;
    require(read(s, &settled(r))?.is_none(), 0x3118)?;
    if let Some(last) = life::latest_wake(s, id)? {
        require((r.wake, r.index) > (last.wake, last.index), 0x3118)?;
    }
    let terms = &current.rules;
    require(matches!(terms.kind, 1 | 4) && p.amount != 0, 0x3114)?;
    require(p.amount <= terms.per_act, 0x3115)?;
    let (spent, charged) = match funding {
        #[cfg(test)]
        Funding::Quoted => fees::aggregate::current(s, id, now, &a.asset, a.charge.amount)?,
        Funding::Direct { spent, fees, reserve, .. } => {
            let gross = fees.checked_add(reserve).ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
            (spent, gross)
        }
    };
    let total = spent.checked_add(p.amount).filter(|v| *v <= terms.per_day).ok_or_else(|| Fail::field(0x3116, 7))?;
    require(terms.recipient == p.recipient && p.recipient != ZERO32, 0x3126)?;
    require(p.recipient != r.runner && p.recipient != r.auditor, 0x3122)?;
    if terms.kind == 4 {
        match funding {
            #[cfg(test)]
            Funding::Quoted => life::mandates::payment(
                s,
                id,
                now,
                &p.recipient,
                &a.asset,
                p.amount,
                total,
                a.charge.amount,
                p.mandate,
                charged,
            ),
            Funding::Direct { cx, reserve, .. } => crate::handlers::shared_mandates::payment(
                s,
                cx,
                id,
                &p.recipient,
                &a.asset,
                p.mandate,
                crate::handlers::shared_mandates::PaymentTotals {
                    amount: p.amount,
                    total,
                    fee: reserve,
                    daily_fees: charged,
                },
            ),
        }
        .map_err(|err| match err {
            Fail::Rule(v) if v.code == 0x311d => Fail::field(0x311d, 12),
            other => other,
        })?;
    } else {
        require(p.mandate == 0, 0x311d)?;
    }
    let sender = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let target = typed::get::<Principal, _>(s, &keys::principal(&p.recipient))?;
    require(
        sender.status == Principal::ACTIVE
            && sender.is_champion()
            && target.status == Principal::ACTIVE
            && target.kind == Principal::PERSON
            && !target.is_champion()
            && sender.anchor != target.anchor
            && money::bound_to(s, &sender.anchor)? == Some(*id)
            && money::bound_to(s, &target.anchor)? == Some(p.recipient),
        0x3126,
    )?;
    require(
        money::balance(s, HolderKind::Address, &address_word(&sender.anchor), &a.asset)? >= p.amount,
        codes::INSUFFICIENT_BALANCE,
    )?;
    let fee = match funding {
        #[cfg(test)]
        Funding::Quoted => {
            budget::check_current(s, env, &a.charge, p.amount)?;
            0
        }
        Funding::Direct { reserve, .. } => reserve,
    };
    // The cap is checked on every path. Only the older quoted handler stores
    // it here. Direct publication commits the metered amount after execution.
    #[cfg(test)]
    let cap = fees::outflow(s, id, now, fee, p.amount)?;
    #[cfg(not(test))]
    fees::outflow(s, id, now, fee, p.amount)?;
    Ok(Valid {
        #[cfg(test)]
        cap,
        sender: sender.anchor,
        recipient: target.anchor,
        total,
    })
}

#[cfg(test)]
pub(super) fn check_all(s: &dyn StateWrite, env: &Env<'_>, a: &Action) -> Result<(), Fail> {
    for p in &a.payments {
        validate(s, env, a, p)?;
    }
    Ok(())
}

// Enclosed by the same overlay as the charge, reservation and disposition.
#[cfg(test)]
pub(super) fn execute(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    a: &Action,
    chosen: &B32,
    pairs: &[service::Pair],
) -> Result<(), Fail> {
    if pairs.len() != a.payments.len() {
        return Err(invariant());
    }
    let (p, pair) = a.payments.iter().zip(pairs).find(|(p, _)| identifier(a, p) == *chosen).ok_or_else(invariant)?;
    let r = &a.request;
    service::recheck(s, env, &r.champion, &body(r, p), pair)?;
    let valid = validate(s, env, a, p)?;
    let id = &r.champion;
    budget::consume(s, env, &a.charge, p.amount)?;
    fees::apply_outflow(s, id, &valid.cap)?;
    transfer(s, env, a, chosen, p, &valid, true)
}

// The caller controls when the fee and daily counters become final.
// Version three can only enter here with a previously checked payment.
pub(super) fn transfer(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    a: &Action,
    chosen: &B32,
    p: &Payment,
    valid: &Valid,
    commit_principal: bool,
) -> Result<(), Fail> {
    let r = &a.request;
    let id = &r.champion;
    money::debit(s, HolderKind::Address, &address_word(&valid.sender), &a.asset, p.amount)?;
    money::credit_address(s, &valid.recipient, p.amount, id, &env.block, env.params)?;
    gov::track_wake(s, id, chosen, &body(r, p), env.block.time_ms)?;
    write(s, &settled(r), chosen)?;
    if commit_principal {
        write(s, &spend(r), &valid.total.to_be_bytes())?;
    }
    let mut latest = chosen.to_vec();
    latest.extend(r.leaf);
    latest.extend(r.version.to_be_bytes());
    latest.extend(r.wake.to_be_bytes());
    latest.extend(r.index.to_be_bytes());
    write(s, &KeyBuilder::new(0xe157).b32(id).build(), &latest)
}
