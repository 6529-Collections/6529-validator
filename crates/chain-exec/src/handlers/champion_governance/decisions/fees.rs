//! Count only debits made by the verified quote consumer, in the same
//! overlay as the charge and its receipt. The counter moves no funds.
use super::*;
use chain_tx::champions::DAY_MS;

pub(super) mod aggregate;

fn key(id: &B32, now: u64, asset: &B32) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(2).b32(id).u64(now / DAY_MS).b32(asset).build()
}

pub(super) fn daily(s: &dyn StateWrite, id: &B32, now: u64, asset: &B32) -> Result<Option<u128>, Fail> {
    read_word(s, &key(id, now, asset)).map(|word| word.map(u128::from_be_bytes))
}

fn record(s: &mut dyn StateWrite, id: &B32, now: u64, asset: &B32, fee: u128) -> Result<(), Fail> {
    require(fee > 0 && *asset != ZERO32 && *id != ZERO32, codes::FIELD_RULE)?;
    let prior = daily(s, id, now, asset)?;
    // A legacy payment without a matching fee history cannot establish
    // that the period has spent zero fees.
    if prior.is_none() {
        let spent = KeyBuilder::new(0xe156).b32(id).u64(now / DAY_MS).build();
        require(read(s, &spent)?.is_none(), 0x311d)?;
    }
    let total = prior.unwrap_or(0).checked_add(fee).ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
    write(s, &key(id, now, asset), &total.to_be_bytes())
}

// The scoped quote never replaces the ordinary wallet's daily outflow
// limit. This detached relay route has no Champion envelope debit. A
// future envelope charging the same payer must not charge these again.
pub(super) fn outflow(
    s: &dyn StateWrite,
    id: &B32,
    now: u64,
    fee: u128,
    amount: u128,
) -> Result<crate::typed::Champion, Fail> {
    use chain_tx::champions as caps;
    let mut current = crate::typed::get::<crate::typed::Champion, _>(s, &chain_state::keys::champion(id))?;
    let today = caps::utc_day(now);
    if current.out_day > today {
        return Err(invariant());
    }
    let used = caps::out_today(current.out_day, current.out_today, now);
    require(caps::within_cap(used, fee, amount, current.daily_out_cap), codes::DAILY_OUT)?;
    current.out_day = today;
    current.out_today = caps::out_after(used, fee, amount);
    Ok(current)
}

pub(super) fn apply_outflow(s: &mut dyn StateWrite, id: &B32, record: &crate::typed::Champion) -> Result<(), Fail> {
    crate::typed::put(s, &chain_state::keys::champion(id), record)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn charge(s: &mut dyn StateWrite, cx: &Cx<'_>, bill: &budget::Charge) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let first = aggregate::opening(s, &bill.champion, now, &cx.params.currency_asset)?;
    let cap = outflow(s, &bill.champion, cx.block.time_ms, bill.amount, 0)?;
    budget::charge(s, cx, bill)?;
    apply_outflow(s, &bill.champion, &cap)?;
    record(s, &bill.champion, cx.block.time_ms, &cx.params.currency_asset, bill.amount)?;
    if first {
        aggregate::initialize(s, &bill.champion, now)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn hold(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    ceiling: &budget::Charge,
    prepaid_fee: u128,
) -> Result<(), Fail> {
    // A hold never opens a day. Its prepaid action must still have a
    // verified current-day history when we consume the approved quote.
    aggregate::current(s, &ceiling.champion, env.block.time_ms, &env.params.currency_asset, prepaid_fee)?;
    let amount = budget::hold_cost(s, env.params)?;
    require(amount > 0 && amount <= ceiling.amount, codes::INSUFFICIENT_BALANCE)?;
    let bill = budget::Charge { amount, ..*ceiling };
    let cap = outflow(s, &bill.champion, env.block.time_ms, amount, 0)?;
    budget::hold(s, env, &bill)?;
    apply_outflow(s, &bill.champion, &cap)?;
    record(s, &bill.champion, env.block.time_ms, &env.params.currency_asset, amount)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    #[test]
    fn fees_accumulate_in_their_asset_and_day_without_a_partial_update() {
        let mut s = State::new();
        let (id, asset) = ([3; 32], [5; 32]);
        assert_eq!(daily(&s, &id, 0, &asset).unwrap(), None);
        record(&mut s, &id, 1, &asset, 7).unwrap();
        record(&mut s, &id, DAY_MS - 1, &asset, 4).unwrap();
        assert_eq!(daily(&s, &id, 1, &asset).unwrap(), Some(11));
        let before = s.roots();
        let refusal = atomic(&mut s, |s| {
            record(s, &id, 1, &asset, 3)?;
            record(s, &id, 1, &asset, u128::MAX)
        });
        assert!(refusal.is_err());
        assert_eq!(s.roots(), before);
        record(&mut s, &id, DAY_MS, &asset, 2).unwrap();
        assert_eq!(daily(&s, &id, DAY_MS, &asset).unwrap(), Some(2));
        assert_eq!(daily(&s, &id, DAY_MS, &[9; 32]).unwrap(), None);
        assert_eq!(daily(&s, &id, DAY_MS - 1, &asset).unwrap(), Some(11));
    }

    #[test]
    fn a_missing_history_after_a_legacy_payment_cannot_reset_fees() {
        let mut s = State::new();
        let id = [8; 32];
        write(&mut s, &KeyBuilder::new(0xe156).b32(&id).u64(1).build(), &12u128.to_be_bytes()).unwrap();
        let before = s.roots();
        assert!(record(&mut s, &id, DAY_MS, &[5; 32], 3).is_err());
        assert_eq!(s.roots(), before);
    }
}
