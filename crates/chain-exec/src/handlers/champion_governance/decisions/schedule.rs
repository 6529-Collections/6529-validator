//! No queue work is free. A pending action purchases a quote at admission.
//! Its work counts against both the Champion slice and remaining system
//! budget. A lift rechecks a recorded winner against current conditions.
#[cfg(test)]
use super::super::Freeze;
use super::*;

#[cfg(test)]
const MAX_ITEMS: u32 = 8;

pub(super) fn slot(r: &Request) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(0).b32(&r.champion).u64(r.wake).u16(r.index).build()
}
pub(super) fn history(digest: &B32) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(1).b32(digest).build()
}
pub(super) fn pending(digest: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(2).b32(digest).build()
}
pub(super) fn done(digest: &B32) -> Vec<u8> {
    KeyBuilder::new(DONE).b32(digest).build()
}

#[cfg(test)]
fn check_bill(b: &budget::Charge, r: &Request, op: u16) -> Result<(), Fail> {
    require(
        b.champion == r.champion
            && b.subject == r.digest
            && b.term == r.term
            && b.revision == r.revision
            && b.op == op
            && b.budget != ZERO32
            && b.quote != ZERO32
            && b.amount > 0,
        codes::FIELD_RULE,
    )
}

#[cfg(test)]
fn receipt(s: &dyn StateWrite, digest: &B32) -> Result<Scheduled, Fail> {
    let data = read(s, &pending(digest))?.ok_or_else(invariant)?;
    let item = Scheduled::parse(&data)?;
    let r = &item.action.request;
    if r.digest != *digest
        || read_word(s, &slot(r))? != Some(*digest)
        || read_word(s, &history(digest))? != Some(r.source)
        || read(s, &done(digest))?.is_some()
    {
        return Err(invariant());
    }
    Ok(item)
}

#[cfg(test)]
fn finish(s: &mut dyn StateWrite, digest: &B32, winner: Option<B32>) -> Result<(), Fail> {
    if read(s, &done(digest))?.is_some() {
        return Err(invariant());
    }
    write(s, &done(digest), &winner.unwrap_or(ZERO32))?;
    remove(s, &pending(digest))
}

// A relay does not choose the recipient, the close time or the fee.
// The committee producer must certify the assigned providers and auditor
// model independently. Its live decision producer is still unavailable.
// Only this entry point accepts verdicts from ordinary callers.
#[cfg(test)]
pub(crate) fn submit(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Action,
    proposal: Option<&Proposal>,
    proofs: &[lifecycle::Proof],
) -> Result<(), Fail> {
    admit(s, cx, a, proposal, verdicts::Evidence::Verdicts(proofs))
}

#[cfg(test)]
pub(crate) fn act(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &Action, proposal: Option<&Proposal>) -> Result<(), Fail> {
    admit(s, cx, a, proposal, verdicts::Evidence::Fixture)
}

#[cfg(test)]
fn admit(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Action,
    proposal: Option<&Proposal>,
    evidence: verdicts::Evidence<'_>,
) -> Result<(), Fail> {
    joint(cx)?;
    let r = &a.request;
    check_bill(&a.charge, r, lifecycle::ACT)?;
    require(r.at.ordinal == 0 && r.expires <= cx.header.expires_at, 0x3120)?;
    require(read(s, &slot(r))?.is_none() && read(s, &history(&r.digest))?.is_none(), 0x3118)?;
    if let Some(p) = proposal {
        ballot::check(r, p)?;
        check_bill(&a.hold, r, APPLY)?;
        require(a.hold.budget == a.charge.budget && a.hold.quote != a.charge.quote, codes::FIELD_RULE)?;
    }
    let offered = proposal.map(|p| &p.ballot);
    payment::choices(a, offered)?;
    committee::admission(s, cx, a, offered)?;
    let pairs = verdicts::check(s, cx, a, evidence)?;
    let env = Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
    let work = budget::close_ru(s, cx, &a.charge)?;
    atomic(s, |s| {
        fees::charge(s, cx, &a.charge)?;
        write(s, &slot(r), &r.digest)?;
        write(s, &history(&r.digest), &r.source)?;
        if let Some(p) = proposal {
            let floor =
                5_000u64.checked_add(1_415 * u64::from(cx.params.rules.state_ru_per_byte)).ok_or_else(invariant)?;
            // The approved quote determines what may be paid. Separately
            // reserve enough capacity for the worst queue repairs in this
            // private trial. Capacity itself never debits the Champion.
            let reserved = work.max(2_200_000);
            require(work >= floor && reserved <= cx.params.rules.system_work_ru(), codes::LIMIT)?;
            payment::check_all(s, &env, a)?;
            ballot::open_act(s, cx, r, p)?;
            let due = p.ballot.closes;
            let item = Scheduled { action: a.clone(), due, work: reserved };
            write(s, &pending(&r.digest), &item.bytes())?;
            verdicts::save(s, &r.digest, &pairs)?;
            queue::ACTIONS.push(s, r.digest, due, reserved)
        } else {
            require(work == 0, codes::FIELD_RULE)?;
            payment::execute(s, &env, a, &r.digest, &pairs)?;
            write(s, &done(&r.digest), &r.digest)
        }
    })
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultAtClose {
    Pay(B32),
    Hold,
    Discard,
}

#[cfg(test)]
fn decision(s: &dyn StateWrite, env: &Env<'_>, item: &Scheduled) -> Result<ResultAtClose, Fail> {
    let a = &item.action;
    let r = &a.request;
    let now = env.block.time_ms;
    if item.due > now {
        return Err(invariant());
    }
    let selected = ballot::selected(s, r, item.due, now)?;
    let Some(choice) = selected else { return Ok(ResultAtClose::Discard) };
    if r.expires <= now
        || r.network != env.params.network_id
        || a.asset != env.params.currency_asset
        || r.wake != now / chain_tx::champions::DAY_MS
    {
        return Ok(ResultAtClose::Discard);
    }
    let historical = committee::historical(s, r)?;
    if frozen(s, &r.champion, now)? {
        return Ok(ResultAtClose::Hold);
    }
    // Admission verified this action, not every future act by the key.
    // A term that ended or a grant revoked before service cannot pay.
    live_key(s, env, &historical.result)?;
    Ok(ResultAtClose::Pay(choice))
}

// Rule refusals lapse an act. Do not confuse a missing witness or
// corrupt record with a refusal: those stop the enclosing block.
#[cfg(test)]
fn eligible<T>(result: Result<T, Fail>) -> Result<Option<T>, Fail> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Fail::Rule(_)) => Ok(None),
        Err(stop @ Fail::Stop(_)) => Err(stop),
    }
}

#[cfg(test)]
fn settle(s: &mut dyn StateWrite, env: &Env<'_>, item: &Scheduled, from_hold: bool) -> Result<(), Fail> {
    let a = &item.action;
    let r = &a.request;
    let digest = &r.digest;
    let pairs = verdicts::load(s, a)?;
    // Only a previously admitted pending charge can reach this branch.
    budget::require_prepaid(s, &a.charge)?;
    let verdict = eligible(decision(s, env, item))?.unwrap_or(ResultAtClose::Discard);
    let paid = match verdict {
        ResultAtClose::Hold => {
            if from_hold {
                return Err(invariant());
            }
            if eligible(atomic(s, |s| fees::hold(s, env, &a.hold, a.charge.amount)))?.is_some() {
                // Only the hold fee is new. The original quote already
                // covered the eventual attempt at settlement.
                let first = !held::present(s, &r.champion)?;
                held::append(s, &r.champion, digest)?;
                if first {
                    let freeze = Freeze::load(s, &r.champion)?;
                    if !freeze.active(env.block.time_ms) {
                        return Err(invariant());
                    }
                    queue::TIMERS.push(s, r.champion, freeze.until, item.work)?;
                }
                return Ok(());
            }
            None
        }
        ResultAtClose::Pay(chosen) => {
            eligible(atomic(s, |s| payment::execute(s, env, a, &chosen, &pairs)))?.map(|()| chosen)
        }
        ResultAtClose::Discard => None,
    };
    verdicts::clear(s, digest)?;
    finish(s, digest, paid)
}

#[cfg(test)]
#[derive(Default, Clone, Copy)]
struct Usage {
    items: u32,
    work: u64,
}

#[cfg(test)]
fn usage_key() -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(5).build()
}

#[cfg(test)]
fn usage(s: &dyn StateWrite, height: u64) -> Result<Usage, Fail> {
    let Some(bytes) = read_word::<20>(s, &usage_key())? else { return Ok(Usage::default()) };
    let mut reader = chain_tx::schema::Reader::new(&bytes);
    let prior = reader.u64().map_err(|_| invariant())?;
    let items = reader.u32().map_err(|_| invariant())?;
    let work = reader.u64().map_err(|_| invariant())?;
    if prior > height || items > MAX_ITEMS || items == 0 || work == 0 {
        return Err(invariant());
    }
    if prior == height {
        Ok(Usage { items, work })
    } else {
        Ok(Usage::default())
    }
}

#[cfg(test)]
fn account(s: &mut dyn StateWrite, height: u64, total: Usage) -> Result<(), Fail> {
    let mut bytes = height.to_be_bytes().to_vec();
    bytes.extend(total.items.to_be_bytes());
    bytes.extend(total.work.to_be_bytes());
    write(s, &usage_key(), &bytes)
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum Entry {
    Due(queue::Ready),
    Timer(queue::Ready),
    Lift(lift::Mark),
}

#[cfg(test)]
fn next(s: &dyn StateWrite, now: u64) -> Result<Option<Entry>, Fail> {
    if let Some(m) = lift::front(s)? {
        return Ok(Some(Entry::Lift(m)));
    }
    let a = queue::ACTIONS.front(s)?.filter(|r| r.due <= now);
    let t = queue::TIMERS.front(s)?.filter(|r| r.due <= now);
    Ok(match (a, t) {
        (Some(a), Some(t)) if a.due < t.due => Some(Entry::Due(a)),
        (_, Some(t)) => Some(Entry::Timer(t)),
        (Some(a), None) => Some(Entry::Due(a)),
        (None, None) => None,
    })
}

#[cfg(test)]
fn held_item(s: &dyn StateWrite, id: &B32) -> Result<Scheduled, Fail> {
    let head = held::head(s, id)?.ok_or_else(invariant)?;
    let item = receipt(s, &head)?;
    if item.action.request.champion != *id {
        return Err(invariant());
    }
    Ok(item)
}

// A stale marker is bookkeeping only. Its original timer is still
// authoritative. No marker may resume a different application of a pause.
#[cfg(test)]
fn classify(s: &dyn StateWrite, entry: Entry, now: u64) -> Result<(u64, Option<queue::Ready>), Fail> {
    match entry {
        Entry::Due(r) | Entry::Timer(r) => Ok((r.work, Some(r))),
        Entry::Lift(mark) => {
            let f = Freeze::load(s, &mark.id)?;
            if f.proposal != mark.proposal || f.until != mark.until || f.active(now) || !held::present(s, &mark.id)? {
                return Ok((chain_tx::work::NetworkQuotes::W1.pause_lift, None));
            }
            let timer = queue::timer(s, &mark.id)?;
            Ok((timer.work, Some(timer)))
        }
    }
}

#[cfg(test)]
fn apply(s: &mut dyn StateWrite, env: &Env<'_>, entry: Entry, row: Option<queue::Ready>) -> Result<(), Fail> {
    if let Entry::Lift(mark) = entry {
        lift::pop(s, mark)?;
    }
    let Some(row) = row else { return Ok(()) };
    if let Entry::Due(_) = entry {
        let item = receipt(s, &row.digest)?;
        if item.due != row.due || item.work != row.work || queue::pop(s)? != row {
            return Err(invariant());
        }
        return settle(s, env, &item, false);
    }
    let id = &row.digest;
    let item = held_item(s, id)?;
    if item.work != row.work {
        return Err(invariant());
    }
    let now = env.block.time_ms;
    let freeze = Freeze::load(s, id)?;
    if freeze.active(now) {
        // A renewal updates once at the old deadline. Never charge
        // another hold or release a decision during a renewed interval.
        if row.due > now || freeze.until <= row.due {
            return Err(invariant());
        }
        return queue::reset(s, id, Some((freeze.until, item.work)));
    }
    held::pop(s, id, &item.action.request.digest)?;
    settle(s, env, &item, true)?;
    let following = if held::present(s, id)? { Some((now, held_item(s, id)?.work)) } else { None };
    queue::reset(s, id, following)
}

/// The caller passes the remaining item and work budgets, then accounts
/// the returned values before invoking any subsequent system lane.
#[cfg(test)]
pub(crate) fn run_due(s: &mut dyn StateWrite, env: &Env<'_>, limit: u32, budget: u64) -> Result<(u32, u64), Fail> {
    let rules = &env.params.rules;
    require(rules.joint_19() && rules.network() && rules.champion_keys(), codes::UNKNOWN_VERSION)?;
    // The cheapest eligible queue item is a stale early-lift marker.
    // With less capacity, do not inspect the queue or usage record.
    if limit == 0 || budget < chain_tx::work::NetworkQuotes::W1.pause_lift {
        return Ok((0, 0));
    }
    let height = env.block.height;
    let prior = usage(s, height)?;
    let available = budget.min(rules.system_work_ru().saturating_sub(prior.work));
    let limit = limit.min(MAX_ITEMS - prior.items).min(rules.system_chunk_items.saturating_sub(prior.items));
    let mut spent = Usage::default();
    // One final probe may establish there is no work that fits. The
    // system caller reserves that invocation cost separately. The
    // returned pair counts only items actually applied.
    while spent.items < limit && available - spent.work >= chain_tx::work::NetworkQuotes::W1.pause_lift {
        let Some(entry) = next(s, env.block.time_ms)? else { break };
        let (work, row) = classify(s, entry, env.block.time_ms)?;
        if work == 0 {
            return Err(invariant());
        }
        if work > available - spent.work {
            break;
        }
        atomic(s, |s| {
            apply(s, env, entry, row)?;
            account(s, height, Usage { items: prior.items + spent.items + 1, work: prior.work + spent.work + work })
        })?;
        spent.items += 1;
        spent.work += work;
    }
    Ok((spent.items, spent.work))
}
