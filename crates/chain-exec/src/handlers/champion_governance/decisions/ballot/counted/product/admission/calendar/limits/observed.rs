//! Exact-slot check for an existing reservation. No opening or dispatch.
//! The controller owns the successful frame::system_steps result and
//! original overlay at the same point in both building and verifying.
//! A report from a request or a different block cannot be used here.
//! This dependency points from chain-block into chain-exec, never back.

use super::*;

#[derive(Debug)]
pub(in super::super::super::super) struct Pressure {
    pub stock: u64,
    pub normal_entitlement: u64,
    // Sum of independent first-unit quotes. No assertion that the peaks
    // coincide or that they are an upper bound on a whole block.
    pub subtotal: u64,
    // No invented idle charges for variable demand. None means unknown.
    pub first: [Option<u64>; 22],
    pub guaranteed_spare: u64,
}

// Even without the first-unit exceptions, run_imported has the entire
// ordinary budget. The section's cap and a previous low measurement are
// not a reservation. This diagnostic deliberately cannot return Allocation.
pub(in super::super::super::super) fn pressure(params: &ExecutionParams) -> Result<Pressure, Fail> {
    let r = &params.rules;
    let stock = stock(r)?;
    let normal_entitlement = r.system_work_ru();
    let mut subtotal = 0;
    let mut first = [None; 22];
    for c in ALL {
        let cost = match c {
            C::Deletion | C::Settle | C::Expiry | C::TdhClean => continue,
            // Native membership and the non-borrowing migration rule.
            // Any migration work still consumes ordinary capacity.
            C::Bindings | C::Migration => 0,
            _ => declared(params, c)?,
        };
        subtotal = add(subtotal, cost)?;
        first[c as usize] = Some(cost);
    }
    Ok(Pressure {
        stock,
        normal_entitlement,
        subtotal,
        first,
        guaranteed_spare: stock.saturating_sub(normal_entitlement),
    })
}

// Borrow only from the executor, after the entire SYSTEM section and
// before VOTES. The frame supplies items_work for TDH_ATTEST, head
// attestations, ETH_EVENTS and daily apply together. An empty successful
// section has an explicit zero. A missing result has no prefix at all.
pub(in super::super::super::super) struct Prefix<'a> {
    pub state: &'a dyn StateWrite,
    pub env: &'a crate::params::Env<'a>,
    pub slot: u64,
    pub profile: B32,
    pub system: &'a SystemRun,
    pub system_items_work: u64,
    pub earlier_actual: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super::super::super) struct Balance {
    pub system: u64,
    pub section: u64,
    pub earlier_held: u64,
    pub remaining: u64,
}

// Always retain the entire earlier allowance even when a preceding
// consumer reports lower actual use. No unsigned wrap or saturated report.
fn balance(run: &SystemRun, section: u64, prior: Option<u64>, hold: u64, stock: u64) -> Result<Balance, Fail> {
    let already = prior.ok_or_else(limit)?;
    require(already <= hold, codes::LIMIT)?;
    let system = measured(run).into_iter().try_fold(run.off_roster, add)?;
    require(system == run.used(), codes::LIMIT)?;
    let claimed = add(add(system, section)?, hold)?;
    let remaining = stock.checked_sub(claimed).ok_or_else(limit)?;
    Ok(Balance { system, section, earlier_held: hold, remaining })
}

#[derive(Debug)]
pub(in super::super::super::super) struct Room {
    pub vote: B32,
    pub slot: u64,
    pub page: u64,
    pub allocation: B32,
    pub seal: B32,
    pub balance: Balance,
    // Not all remaining capacity belongs to this operation.
    pub authorized_ru: u64,
}

// The independent expected pin is still required. The sealed calendar row
// authenticates the existing reservation but cannot create a trusted demand
// source on its own. Never grant future capacity by examining this block.
// This is a stand-alone read path. In a combined executor the lane, book
// and grant lookups must be shared or their additional cost accounted for.
#[allow(clippy::too_many_arguments)]
pub(in super::super::super::super) fn available(
    prefix: Option<&Prefix<'_>>,
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    proof: Option<&Certificate>,
    expected: Option<&B32>,
) -> Result<Room, Fail> {
    let x = prefix.ok_or_else(limit)?;
    let t = &a.reservation;
    let at = super::super::super::check_clock(cx, p, t, None)?;
    let active = &x.env.params.rules;
    require(
        cx.fee.is_none()
            && x.slot == at
            && x.env.block.height == cx.block.height
            && x.env.block.time_ms == cx.block.time_ms
            && x.env.params.activation_day == cx.params.activation_day
            && active.network_id == cx.params.network_id
            && active.version == cx.params.rules.version
            && x.profile == t.capacity.profile
            && d.network == active.network_id
            && d.plan == p.commitment()
            && d.policy == t.policy.commitment()
            && a.position.height < cx.block.height
            && a.position.at < cx.block.time_ms
            && a.position.principal == p.owner
            && a.receipt == t.commitment(d, p, r)?,
        codes::FIELD_RULE,
    )?;

    let scope = Scope::of(a);
    let z = authenticated(cx.params, scope, proof, expected)?;
    let origin = authenticated(x.env.params, scope, proof, expected)?;
    let e = &z.envelope;
    require(origin.envelope.calendar == e.calendar && origin.stock == z.stock, codes::FIELD_RULE)?;
    e.validate(cx, t, p, r)?;
    let seal = e.seal(&a.receipt);
    let id = super::super::super::confirmed(x.state, d, p, r, t)?;
    let key = subkey(&id, super::super::RECORD);
    let stored = x.state.get(&key).map_err(AccessError::State)?;
    if seal == ZERO32 || stored != Some(super::super::row(&id, &seal)) {
        return Err(invariant());
    }
    let due = lane::index::due(x.state, &d.network, at)?.ok_or_else(invariant)?;
    let lane::index::Kind::Page(page) = due.kind else {
        return Err(invariant());
    };
    if due.id != id || due.allocation != p.allocation {
        return Err(invariant());
    }
    // due() has checked the exact immutable page slot and original lane
    // allocation. The actual counter still checks the cut and progress.
    let balance = balance(x.system, x.system_items_work, x.earlier_actual, e.earlier, z.stock)?;
    let used = Used { system: x.system, body: x.system_items_work, earlier: e.earlier };
    if z.remaining(at, &used, scope.guarantee)? != balance.remaining {
        return Err(invariant());
    }
    Ok(Room { vote: id, slot: at, page, allocation: due.allocation, seal, balance, authorized_ru: scope.guarantee })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> ExecutionParams {
        use chain_tx::{ids, versions};
        let mut r = NetworkRules::v1(ids::NETWORK_ID_CHAIN_1);
        for n in 1..=19 {
            r.version = n;
            r.define(versions::definition(n).unwrap());
            if let Some(params) = versions::entry_params(n) {
                r.apply_params(&params).unwrap();
            }
        }
        ExecutionParams::lone(r)
    }

    #[test]
    fn ordinary_budget_has_no_unconditional_future_spare() {
        let p = params();
        let risk = pressure(&p).unwrap();
        assert_eq!(risk.stock, 2_000_000);
        assert_eq!(risk.normal_entitlement, risk.stock);
        assert_eq!(risk.guaranteed_spare, 0);
        let quiet = balance(&SystemRun::default(), 0, Some(0), 0, risk.stock).unwrap();
        assert_eq!(quiet.remaining, risk.stock);
        assert_eq!(pressure(&p).unwrap().guaranteed_spare, 0);
    }

    #[test]
    fn independent_peaks_exceed_stock_even_before_unquoted_shapes() {
        let p = params();
        let risk = pressure(&p).unwrap();
        let read = p.rules.prices().read();
        // 6 fixed + 16 wallets + 3 per narrow scope + 3 cursor.
        let reads = (6 + 16 + 3 * 64 + 3) * read;
        assert_eq!(reads, 802_900);
        assert!(risk.first[C::GrantScan as usize].unwrap() >= reads);
        assert!(reads > risk.stock - 1_470_000);
        assert!(risk.subtotal > risk.stock);
        for c in ALL {
            let variable = matches!(c, C::Deletion | C::Settle | C::Expiry | C::TdhClean);
            assert_eq!(risk.first[c as usize].is_none(), variable);
        }
        assert_eq!(risk.first[C::Migration as usize], Some(0));
        assert_eq!(risk.first[C::Bindings as usize], Some(0));
    }

    #[test]
    fn mixed_report_retains_every_earlier_claim_despite_low_spend() {
        // Existing mixed-work test run, independent of the joint forecast.
        // Its real 62,500 is a single report only. Other inputs synthetic.
        let run = crate::system::count_work_probe();
        assert_eq!(run.used(), 62_500);
        let section = 5_000 + 8_200;
        let held = 454_300;
        let x = balance(&run, section, Some(0), held, 2_000_000).unwrap();
        assert_eq!(x.remaining, 1_470_000);
        assert_eq!(x, balance(&run, section, Some(held), held, 2_000_000).unwrap());
        assert!(balance(&run, section, None, held, 2_000_000).is_err());
        assert!(balance(&run, section, Some(held + 1), held, 2_000_000).is_err());
        let y = balance(&run, section + 1, Some(0), held, 2_000_000).unwrap();
        assert_eq!(y.remaining, 1_469_999);
    }

    #[test]
    fn checked_sum_rejects_saturated_system_and_section_overruns() {
        let mut x = SystemRun { standing_seed: 4, off_roster: 3, ..Default::default() };
        x.reclaim.work = 1;
        x.payment_migration.work = 2;
        assert_eq!(balance(&x, 2, Some(0), 8, 20).unwrap().remaining, 0);
        assert!(balance(&x, 3, Some(0), 8, 20).is_err());
        assert!(balance(&x, u64::MAX, Some(0), 0, 20).is_err());
        assert!(balance(&x, 1, Some(0), u64::MAX, 20).is_err());
        x.merge = u64::MAX;
        assert_eq!(x.used(), u64::MAX);
        assert!(balance(&x, 0, Some(0), 0, u64::MAX).is_err());
    }
}

pub(in super::super::super::super) mod interval;
