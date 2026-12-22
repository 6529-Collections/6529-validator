//! Establish a zero before the first fee of the UTC day. Later reads
//! require both totals. Missing records are never reconstructed from a
//! submitted payment, a previous quote, or a reported subtotal.
use super::*;
use crate::handlers::champion_lifecycle;
use crate::typed::{self, Champion};
use chain_state::keys;
use chain_tx::champions::{self, DAY_MS};

fn spent_key(id: &B32, now: u64) -> Vec<u8> {
    KeyBuilder::new(0xe156).b32(id).u64(now / DAY_MS).build()
}

fn verified(s: &dyn StateWrite, id: &B32, now: u64, asset: &B32, opening: bool) -> Result<Option<(u128, u128)>, Fail> {
    let day = now / DAY_MS;
    let subject = typed::get::<Champion, _>(s, &keys::champion(id))?;
    if subject.founder == ZERO32 || subject.out_day > champions::utc_day(now) {
        return Err(invariant());
    }
    let out = champions::out_today(subject.out_day, subject.out_today, now);
    let latest = champion_lifecycle::latest_wake(s, id)?;
    if latest.as_ref().is_some_and(|last| last.wake > day) {
        return Err(invariant());
    }
    let paid_today = latest.is_some_and(|last| last.wake == day);
    let principal = read_word(s, &spent_key(id, now))?.map(u128::from_be_bytes);
    let fees = daily(s, id, now, asset)?;
    match (principal, fees) {
        (None, None) if opening && out == 0 && !paid_today => Ok(None),
        (Some(paid), Some(charged))
            if charged > 0 && (paid > 0) == paid_today && paid.checked_add(charged).is_some_and(|sum| sum <= out) =>
        {
            Ok(Some((paid, charged)))
        }
        // A refusal to start cannot consume an allowance, move funds or
        // replace a grant. Unrelated outflow alone proves no fee history.
        _ if opening => Err(Fail::field(0x311d, 12)),
        // Never convert missing state on an already paid request to a
        // negative vote or expired grant. Preserve the outer overlay.
        _ => Err(invariant()),
    }
}

#[cfg(test)]
pub(in crate::handlers::champion_governance::decisions) fn opening(
    s: &dyn StateWrite,
    id: &B32,
    now: u64,
    asset: &B32,
) -> Result<bool, Fail> {
    day_opening(s, id, now, asset)
}

#[cfg(test)]
fn day_opening(s: &dyn StateWrite, id: &B32, now: u64, asset: &B32) -> Result<bool, Fail> {
    Ok(verified(s, id, now, asset, true)?.is_none())
}

#[cfg(test)]
pub(in crate::handlers::champion_governance::decisions) fn current(
    s: &dyn StateWrite,
    id: &B32,
    now: u64,
    asset: &B32,
    expected_fee: u128,
) -> Result<(u128, u128), Fail> {
    let (paid, fees) = verified(s, id, now, asset, false)?.ok_or_else(invariant)?;
    if expected_fee == 0 || fees < expected_fee {
        return Err(invariant());
    }
    Ok((paid, fees))
}

#[cfg(test)]
pub(super) fn initialize(s: &mut dyn StateWrite, id: &B32, now: u64) -> Result<(), Fail> {
    write(s, &spent_key(id, now), &0u128.to_be_bytes())
}

// Admission with no previous payment is allowed only when the existing
// paired-record and current-wake rules establish a genuine zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::handlers::champion_governance::decisions) struct Before {
    prior: Option<(u128, u128)>,
}

impl Before {
    pub(in crate::handlers::champion_governance::decisions) fn load(
        s: &dyn StateWrite,
        id: &B32,
        now: u64,
        asset: &B32,
    ) -> Result<Self, Fail> {
        Ok(Self { prior: verified(s, id, now, asset, true)? })
    }

    pub(in crate::handlers::champion_governance::decisions) fn totals(self) -> (u128, u128) {
        self.prior.unwrap_or((0, 0))
    }

    // The wake may already have advanced in the successful child. The
    // parent counters must still be exactly as observed before reservation.
    pub(in crate::handlers::champion_governance::decisions) fn commit(
        self,
        s: &mut dyn StateWrite,
        id: &B32,
        now: u64,
        asset: &B32,
        amount: u128,
        actual: u128,
    ) -> Result<(), Fail> {
        let before = read_word(s, &spent_key(id, now))?.map(u128::from_be_bytes);
        if self.prior.map(|pair| pair.0) != before
            || self.prior.map(|pair| pair.1) != daily(s, id, now, asset)?
            || actual == 0
        {
            return Err(invariant());
        }
        let (paid, charged) = self.totals();
        let total = paid.checked_add(amount).ok_or_else(invariant)?;
        let fees = charged.checked_add(actual).ok_or_else(invariant)?;
        let cap = outflow(s, id, now, actual, amount)?;
        apply_outflow(s, id, &cap)?;
        record(s, id, now, asset, actual)?;
        if before != Some(total) {
            write(s, &spent_key(id, now), &total.to_be_bytes())?;
        }
        if verified(s, id, now, asset, false)? != Some((total, fees)) {
            return Err(invariant());
        }
        Ok(())
    }
}

// An ordinary grant already spends the header maximum against the daily
// outflow cap. Record its actual, settled fee only. The transaction
// driver owns this witness between coverage and settlement.
pub(crate) struct GrantDay {
    id: B32,
    now: u64,
    asset: B32,
    before: Before,
}

impl GrantDay {
    pub(crate) fn load(s: &dyn StateWrite, id: B32, now: u64, asset: B32) -> Result<Self, Fail> {
        Ok(Self { id, now, asset, before: Before::load(s, &id, now, &asset)? })
    }

    pub(crate) fn growth(&self) -> u64 {
        if self.before.prior.is_none() {
            crate::champions::GRANT_DAY_BYTES
        } else {
            0
        }
    }

    pub(crate) fn record(
        self,
        s: &mut dyn StateWrite,
        diff: &chain_state::state::Diff,
        actual: u128,
    ) -> Result<(), Fail> {
        let fee = key(&self.id, self.now, &self.asset);
        let paid = spent_key(&self.id, self.now);
        // Neither the grant handler nor ordinary fee payment owns these
        // keys. Require the entire overlay since the reads to agree.
        if diff.contains_key(&paid) || diff.contains_key(&fee) || actual == 0 {
            return Err(invariant());
        }
        let total = self.before.totals().1.checked_add(actual).ok_or_else(invariant)?;
        if self.before.prior.is_none() {
            write(s, &paid, &0u128.to_be_bytes())?;
        }
        write(s, &fee, &total.to_be_bytes())
    }
}
