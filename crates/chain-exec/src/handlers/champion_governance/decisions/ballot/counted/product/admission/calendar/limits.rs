//! Detached check of one certified demand envelope, common to every covered
//! slot. The trusted executor must pin the commitment from accepted state,
//! independently of the ballot. In particular, this code cannot establish
//! future queue contents, idle components, or outstanding allocations.
//!
//! Match SystemRun::used in its exact field order. The off-roster walk is
//! ordinary demand only. Payment migration also needs room before its first
//! unit, but has its own rule cap and an explicit row. Fences and the start
//! of settlement are outside this RU budget.

use super::*;
use crate::params::Params as ExecutionParams;
use chain_tx::rules::Rules as NetworkRules;
use chain_tx::work::{self as tx_work, ptdh as units};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(in super::super::super) enum Component {
    Sweep = 0,
    Deletion,
    StandingSeed,
    Settle,
    Raise,
    Expiry,
    Bindings,
    Merge,
    Rating,
    Champions,
    GrantScan,
    VoteScan,
    Roster,
    TdhClean,
    EthClean,
    Marks,
    GrantSettle,
    Import,
    Market,
    Migration,
    Deadlines,
    Reclaim,
}

use self::Component as C;

const ALL: [C; 22] = [
    C::Sweep,
    C::Deletion,
    C::StandingSeed,
    C::Settle,
    C::Raise,
    C::Expiry,
    C::Bindings,
    C::Merge,
    C::Rating,
    C::Champions,
    C::GrantScan,
    C::VoteScan,
    C::Roster,
    C::TdhClean,
    C::EthClean,
    C::Marks,
    C::GrantSettle,
    C::Import,
    C::Market,
    C::Migration,
    C::Deadlines,
    C::Reclaim,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super::super) enum First {
    // Proven no work throughout the interval, never the default for a gap.
    Idle,
    // Price the worst first unit at the ordinary declarations below.
    Due,
    // The queue is still read on a block with no pending merge.
    ProbeOnly,
    // Only for a stage that cannot run its first unit over budget.
    WithinBudget,
    // The certified whole first charge, including shared work and side
    // effects. The known static floor is necessary but not sufficient.
    Upper(u64),
    // Includes any zero-key pairs cleared without a further room check.
    PairEnds(u32),
}

impl First {
    fn code(self) -> (u8, u64) {
        match self {
            Self::Idle => (0, 0),
            Self::Due => (1, 0),
            Self::ProbeOnly => (2, 0),
            Self::WithinBudget => (3, 0),
            Self::Upper(n) => (4, n),
            Self::PairEnds(n) => (5, n.into()),
        }
    }
}

#[derive(Clone, Copy)]
pub(in super::super::super) struct Line {
    pub component: Component,
    // Per-block upper bound on work in addition to the first allowance.
    pub normal: u64,
    pub first: First,
}

#[derive(Clone, Copy)]
pub(in super::super::super) struct Certificate {
    pub profile: B32,
    pub first: u64,
    pub until: u64,
    pub lines: [Option<Line>; 22],
    pub off_roster: Option<u64>,
    pub body: Option<u64>,
    pub earlier: Option<u64>,
    pub hash_ru: u64,
    pub overhead_ru: u64,
}

fn add(a: u64, b: u64) -> Result<u64, Fail> {
    a.checked_add(b).ok_or_else(limit)
}

fn mul(a: u64, b: u64) -> Result<u64, Fail> {
    a.checked_mul(b).ok_or_else(limit)
}

fn maximum<const N: usize>(items: [u64; N]) -> Result<u64, Fail> {
    items.into_iter().max().ok_or_else(limit)
}

// Only the existing joint 19 profile. Its predicate alone also accepts 20.
// Reject malformed percentages before calling system_work_ru, whose debug
// invariant expects an already validated Rules.
fn stock(r: &NetworkRules) -> Result<u64, Fail> {
    require(
        r.version == 19
            && r.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1
            && (1..=10_000).contains(&r.system_work_bps)
            && r.slot_ms != 0
            && r.system_chunk_items != 0
            && u64::from(r.max_wallets_per_identity) <= tx_work::MAX_WALLETS_CEILING
            && u64::from(r.max_scope_items) <= units::SCOPE_ITEMS_CEILING
            && u64::from(r.max_narrow_scopes) <= units::NARROW_SCOPES_CEILING
            && r.joint_19()
            && r.native_membership()
            && crate::merges::queue::runs(r),
        codes::LIMIT,
    )?;
    let ru = CEILING.min(r.system_work_ru());
    require(ru > 0, codes::LIMIT)?;
    Ok(ru)
}

// Execution prices reads and writes at the current table. The system-day
// rule gives shape counts but quotes its own work at version 1's table.
fn raise(r: &NetworkRules, prices: &crate::prices::Prices) -> Result<u64, Fail> {
    let unit = r.worst_system_day().1.raise_unit;
    add(prices.raise_unit(), add(mul(unit.reads, prices.raise_read())?, mul(unit.writes, prices.raise_write())?)?)
}

// Use the global shape ceilings so a prior, larger eligible record cannot
// be underpriced after a reduction of the current admission caps. Include
// read-only work as well as the record-writing cases of the commit rule.
fn grant(r: &NetworkRules, settle: bool) -> Result<u64, Fail> {
    let p = r.prices();
    let k = units::SCOPE_ITEMS_CEILING;
    let w = crate::ptdh::scan::Work::of(p);
    let price = if settle {
        maximum([
            w.skip(),
            units::activation(k, true).price(p),
            units::activation(k, false).price(p),
            units::release(k).price(p),
        ])?
    } else {
        maximum([
            w.skip(),
            w.passed(),
            w.grantor_skipped(),
            w.lent_passed(),
            w.queue_check(),
            add(w.take_entry(), w.end_entry())?,
            w.gone_entry(),
            units::walked(k).price(p),
            units::end(k, true).price(p),
            units::end(k, false).price(p),
            units::check(tx_work::MAX_WALLETS_CEILING, units::NARROW_SCOPES_CEILING).price(p),
        ])?
    };
    add(w.cursor(), price)
}

fn votes(r: &NetworkRules) -> Result<u64, Fail> {
    let w = crate::decisions::Work::of(r.prices());
    // decisions::credit::reads adds the principal and its wallets to the
    // pTDH room test, including the signer-change row where applicable.
    let reads = add(add(1, tx_work::MAX_WALLETS_CEILING)?, units::VOTE_SET_READS)?;
    let reduction = maximum([
        w.scan_end_empty,
        w.scan_unchanged,
        w.scan_cut,
        w.scan_cut_to_zero,
        add(w.walk_read, w.release_more)?,
    ])?;
    maximum([w.scan_leave, add(w.scan_step, reduction)?, add(w.scan_check, mul(reads, w.credit_read)?)?])
}

// The deciding and reclaim queues currently share the flat deposit price.
// Only the declared kind is read. No actual item or identity is required.
fn deposit(kind: u16) -> u64 {
    crate::handlers::ai_payments::item_cost(&chain_state::queue::Item {
        kind,
        due_time: 0,
        object_ref: ZERO32,
        data: Vec::new(),
    })
}

// Only the trusted executor can bound variable jobs, routes, and queue
// payloads. Cross-check its complete bound against declared first costs.
// The ordinary commit table counts *records*, not all of their execution RU.
fn floor(params: &ExecutionParams, kind: C) -> Result<u64, Fail> {
    let r = &params.rules;
    match kind {
        C::Deletion => {
            let p = params.switch_work(r.is_linear()).ok_or_else(limit)?;
            let queue = add(p.queue_item(), add(p.pending_check(), p.pending_delete())?)?;
            let unit = maximum([
                add(p.open_day(), p.key_index())?,
                add(p.open_account(), p.key_bucket().max(p.own_bucket()))?,
                p.number(),
                add(p.open_queue(), queue)?,
                add(p.open_pools(), add(p.asset_number(), p.share())?)?,
                add(p.switch_jobs(), p.job())?,
            ])?;
            add(p.block(), unit)
        }
        C::Settle => {
            let rules = params.settle_tables().ok_or_else(limit)?;
            let p = rules.work();
            let days = u64::from(r.award_walk_days_max()).checked_sub(1).ok_or_else(limit)?;
            let shared = add(p.chunk(), mul(days, p.range_day())?)?;
            let unit = maximum([p.settled(), p.fold(), p.fold_linked(), p.leave()])?;
            add(shared, add(p.account(), unit)?)
        }
        C::Expiry => {
            let basic = chain_tx::rules::queue_kinds(r.prices(), r.version, r.identity_extras);
            let known = basic.iter().map(|item| item.price).max().ok_or_else(limit)?;
            let costs = crate::items::ItemCosts::of(params);
            Ok(known.max(costs.cost(&crate::items::grant_end(&ZERO32, 0))))
        }
        _ => Err(limit()),
    }
}

fn declared(params: &ExecutionParams, kind: C) -> Result<u64, Fail> {
    let r = &params.rules;
    let prices = crate::prices::Prices::of(r);
    let p = r.prices();
    match kind {
        C::Sweep => {
            // highest_below can cross more than one sparse bitmap chunk.
            let chunks = r.lapse_chunks();
            add(mul(chunks, prices.sweep_chunk())?, add(prices.sweep_entry(), prices.sweep_removal())?)
        }
        // standing::seeds::seed_apply bills 2,000 RU per day and catches
        // up at most day - 63 through day, regardless of the slot gap.
        C::StandingSeed => mul(64, 2_000),
        C::Raise => raise(r, &prices),
        C::Merge => {
            let probe = p.read().max(p.absent());
            let entry = add(chain_tx::merges::DEAREST_UNIT, if r.devices() { p.read() } else { 0 })?;
            let step = chain_tx::merges::p65_unit(p).max(entry);
            add(probe, add(crate::merges::queue::STEP_PER_UNIT, step)?)
        }
        C::Rating => {
            let scan = prices.scan();
            let hook = add(p.read(), p.read().max(p.absent()))?;
            let check = add(scan.rater_checked(), add(mul(scan.cap_wallet(), tx_work::MAX_WALLETS_CEILING)?, hook)?)?;
            let unit = units::rating_items(p).into_iter().map(|x| x.price).max().ok_or_else(limit)?;
            Ok(check.max(unit).max(scan.rating_reduced()))
        }
        // SystemRun combines the daily pass with queue 3. Each has
        // its own first unit when both are due in one block.
        C::Champions if chain_tx::actions::active(r) => {
            add(tx_work::champions::PASS_UNIT, tx_work::champions::FREEZE_LAPSE)
        }
        C::Champions => Ok(tx_work::champions::PASS_UNIT),
        C::GrantScan => grant(r, false),
        C::VoteScan => votes(r),
        C::Roster => add(prices.scan_account(), mul(prices.scan_wallet(), tx_work::MAX_WALLETS_CEILING)?),
        C::EthClean => {
            let h = crate::eth::head::HeadPrices::of(r);
            add(h.step_reads(), add(h.unit(), h.stop_write())?)
        }
        C::Marks => {
            let m = crate::settle::marks::MarkPrices::of(r);
            add(m.block(), m.unit(1, 0, true).0.max(m.unit(0, 0, true).0))
        }
        C::GrantSettle => grant(r, true),
        C::Import => {
            // The three current plans are identities, waves and handle fix.
            require(crate::import::kinds().len() == 3, codes::LIMIT)?;
            Ok(crate::import::IMPORT_UNIT_RU.max(crate::import::handle_fix::UNIT_RU))
        }
        C::Market => Ok(tx_work::market::ORDER_END_RUN),
        C::Deadlines => Ok(deposit(crate::handlers::ai_payments::DECIDE_DEPOSIT)),
        C::Reclaim => {
            Ok(deposit(crate::handlers::ai_payments::TICKET_EXPIRY).max(tx_work::ai_channels::payment_settle()))
        }
        // No catch-all zero for a missing shape. Native membership ends
        // the binding pass without a unit. It requires an explicit Idle.
        C::Deletion | C::Settle | C::Expiry | C::Bindings | C::TdhClean | C::Migration => Err(limit()),
    }
}

impl Line {
    fn allowance(self, params: &ExecutionParams) -> Result<u64, Fail> {
        let r = &params.rules;
        match (self.component, self.first) {
            (C::Migration, First::WithinBudget) => {
                use crate::handlers::ai_payments::legacy;
                let cap = if chain_tx::ai_payments::index_enabled(r) {
                    mul(legacy::worst(r), r.system_chunk_items.into())?.min(legacy::LIMIT)
                } else {
                    0
                };
                require(self.normal <= cap, codes::LIMIT)?;
                Ok(0)
            }
            (C::Migration, _) | (C::Merge, First::Idle) => Err(limit()),
            (_, First::Idle) => {
                require(self.normal == 0, codes::LIMIT)?;
                Ok(0)
            }
            (C::Merge, First::ProbeOnly) => {
                require(self.normal == 0, codes::LIMIT)?;
                Ok(r.prices().read().max(r.prices().absent()))
            }
            (C::TdhClean, First::PairEnds(n)) => {
                require(u64::from(n) <= chain_state::records::MAX_TDH_CLEAN_PAIRS as u64, codes::LIMIT)?;
                let a = crate::attest::AttestPrices::of(r);
                add(a.unit(2), mul(u64::from(n), a.pair_end())?)
            }
            (_, First::Due) => declared(params, self.component),
            (_, First::Upper(upper)) => {
                require(upper >= floor(params, self.component)?, codes::LIMIT)?;
                Ok(upper)
            }
            _ => Err(limit()),
        }
    }
}

// Scope belongs to the accepted opening. Its receipt already binds the
// immutable plan, lane allocation, service profile, and requested capacity.
#[derive(Clone, Copy)]
struct Scope {
    branch: B32,
    height: u64,
    at: u64,
    principal: B32,
    tx: B32,
    receipt: B32,
    profile: B32,
    rules: u32,
    until: u64,
    prior: u64,
    guarantee: u64,
}

impl Scope {
    fn of(a: &Approved) -> Self {
        let c = a.reservation.capacity;
        Self {
            branch: a.position.branch,
            height: a.position.height,
            at: a.position.at,
            principal: a.position.principal,
            tx: a.position.tx,
            receipt: a.receipt,
            profile: c.profile,
            rules: c.rules,
            until: c.until,
            prior: c.other_system_ru,
            guarantee: c.guaranteed_ru,
        }
    }
}

struct Checked {
    envelope: Envelope,
    maxima: [u64; 22],
    walk: u64,
    stock: u64,
}

impl Certificate {
    fn quote(&self, params: &ExecutionParams, t: Scope) -> Result<Checked, Fail> {
        let r = &params.rules;
        let stock = stock(r)?;
        let body = self.body.ok_or_else(limit)?;
        let earlier = self.earlier.ok_or_else(limit)?;
        let walk = self.off_roster.ok_or_else(limit)?;
        let base = add(add(mul(159, r.prices().read())?, mul(70, self.hash_ru)?)?, self.overhead_ru)?;
        require(
            ![t.branch, t.principal, t.tx, t.receipt, t.profile].contains(&ZERO32)
                && t.profile == self.profile
                && r.version == t.rules
                && self.first < self.until
                && self.until <= t.until
                && body >= DAILY_APPLY
                && self.hash_ru > 0
                && self.overhead_ru > 0
                && base <= t.guarantee
                && walk <= r.off_roster_share().ok_or_else(limit)?,
            codes::LIMIT,
        )?;
        let mut b = b"6529/champion/count-system-bounds/v1".to_vec();
        for id in [
            r.network_id,
            chain_tx::params::params_hash(&r.params()),
            t.branch,
            t.principal,
            t.tx,
            t.receipt,
            self.profile,
        ] {
            b.extend(id);
        }
        b.extend(r.version.to_be_bytes());
        for n in [
            t.height,
            t.at,
            stock,
            t.until,
            t.prior,
            t.guarantee,
            self.first,
            self.until,
            walk,
            body,
            earlier,
            self.hash_ru,
            self.overhead_ru,
        ] {
            b.extend(n.to_be_bytes());
        }
        let mut normal = walk;
        let mut first_units = 0;
        let mut maxima = [0; 22];
        for (i, component) in ALL.into_iter().enumerate() {
            let line = self.lines[i].ok_or_else(limit)?;
            require(line.component == component, codes::LIMIT)?;
            let cost = line.allowance(params)?;
            let (tag, arg) = line.first.code();
            b.extend([component as u8, tag]);
            for n in [arg, line.normal, cost] {
                b.extend(n.to_be_bytes());
            }
            maxima[i] = add(line.normal, cost)?;
            match component {
                C::Deadlines => {
                    // Exactly halt_clock::deadlines, before rounding.
                    let n =
                        u128::from(r.txs_max_ru()) * u128::from(r.system_work_bps) * u128::from(r.deadline_work_bps);
                    let cap = u64::try_from(n / 100_000_000).map_err(|_| limit())?;
                    require(maxima[i] <= cap.max(cost), codes::LIMIT)?;
                }
                C::Reclaim => {
                    let cap = mul(cost, r.reclaim_items_max.into())?;
                    require(maxima[i] <= cap, codes::LIMIT)?;
                }
                _ => {}
            }
            normal = add(normal, line.normal)?;
            first_units = add(first_units, cost)?;
        }
        let envelope = Envelope {
            calendar: keccak256(&b),
            profile: self.profile,
            first: self.first,
            until: self.until,
            normal,
            first_units,
            body,
            earlier,
            hash_ru: self.hash_ru,
            overhead_ru: self.overhead_ru,
        };
        let prior = envelope.sum()?;
        require(
            envelope.calendar != ZERO32 && first_units > 0 && prior == t.prior && add(prior, t.guarantee)? <= stock,
            codes::LIMIT,
        )?;
        Ok(Checked { envelope, maxima, walk, stock })
    }

    // Serialization for the independent producer. A digest calculated here
    // from a request does not prove that its maxima or idle states are true.
    pub(in super::super::super) fn commitment(&self, params: &ExecutionParams, a: &Approved) -> Result<B32, Fail> {
        Ok(self.quote(params, Scope::of(a))?.envelope.calendar)
    }
}

fn authenticated(
    params: &ExecutionParams,
    scope: Scope,
    proof: Option<&Certificate>,
    expected: Option<&B32>,
) -> Result<Checked, Fail> {
    let pin = expected.filter(|x| **x != ZERO32).ok_or_else(limit)?;
    let checked = proof.ok_or_else(limit)?.quote(params, scope)?;
    require(*pin == checked.envelope.calendar, codes::LIMIT)?;
    Ok(checked)
}

// expected must come from executor state for this opening, never from the
// certificate, ballot, or claimant. No trusted producer is installed here.
pub(in super::super::super) fn issue(
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    proof: Option<&Certificate>,
    expected: Option<&B32>,
) -> Result<Allocation, Fail> {
    joint(cx)?;
    a.position.check(cx)?;
    let t = &a.reservation;
    require(
        d.network == cx.params.rules.network_id
            && d.plan == p.commitment()
            && p.owner == a.position.principal
            && t.policy.commitment() == d.policy
            && t.commitment(d, p, r)? == a.receipt
            && t.capacity.service(cx, d)? == p.close_slot,
        codes::FIELD_RULE,
    )?;
    let bounds = authenticated(cx.params, Scope::of(a), proof, expected)?.envelope;
    bounds.validate(cx, t, p, r)?;
    let accepted = bounds.seal(&a.receipt);
    require(accepted != ZERO32, codes::LIMIT)?;
    Ok(Allocation { bounds, accepted })
}

// Keep this list exhaustive. A new system report field requires an explicit
// decision about its accounting, even if aggregate used() still fits.
fn measured(x: &SystemRun) -> [u64; 22] {
    let SystemRun {
        sweep,
        deletion,
        standing_seed,
        settle,
        raise_work,
        raise: _,
        queue,
        bindings,
        merge,
        scan,
        champions,
        grants,
        votes,
        off_roster: _,
        roster,
        tdh_clean,
        eth_clean,
        marks,
        grant_settle,
        import,
        market,
        payment_migration,
        deadlines,
        reclaim,
        fences: _,
    } = x;
    [
        sweep.work,
        deletion.as_ref().map_or(0, |d| d.work),
        *standing_seed,
        settle.chunks.work,
        *raise_work,
        queue.work,
        *bindings,
        *merge,
        *scan,
        *champions,
        *grants,
        *votes,
        roster.work,
        tdh_clean.work,
        eth_clean.work,
        marks.work,
        *grant_settle,
        import.work,
        market.work,
        payment_migration.work,
        deadlines.work,
        reclaim.work,
    ]
}

impl Checked {
    fn remaining(&self, slot: u64, used: &Used<'_>, guarantee: u64) -> Result<u64, Fail> {
        let e = &self.envelope;
        require(
            (e.first..e.until).contains(&slot)
                && used.system.off_roster <= self.walk
                && measured(used.system).iter().zip(self.maxima).all(|(&run, cap)| run <= cap),
            codes::LIMIT,
        )?;
        let left = used.remaining(e, self.stock)?;
        require(left >= guarantee, codes::LIMIT)?;
        Ok(left)
    }
}

// Reopen the original certificate before the scheduled page, against the
// current rules and exact slot. The caller still authenticates the approved
// opening and calendar record and checks the current count cursor.
pub(in super::super::super) fn remaining(
    cx: &Cx<'_>,
    a: &Approved,
    proof: Option<&Certificate>,
    expected: Option<&B32>,
    used: &Used<'_>,
) -> Result<u64, Fail> {
    let t = Scope::of(a);
    let checked = authenticated(cx.params, t, proof, expected)?;
    checked.remaining(slot(cx, cx.block.time_ms)?, used, t.guarantee)
}

// A synthetic, independently metered allocation for tests. Preserve the
// caller's dynamic profile and interval. The remaining charged space here
// is a fixture parameter, not evidence about any real outstanding work.
#[cfg(test)]
fn sample(params: &ExecutionParams, t: Scope, first: u64, until: u64) -> Result<Certificate, Fail> {
    let lines = ALL.map(|component| {
        Some(match component {
            C::Merge => Line { component, normal: 0, first: First::ProbeOnly },
            C::Migration => Line { component, normal: 0, first: First::WithinBudget },
            C::Champions => Line { component, normal: 62_500, first: First::Due },
            _ => Line { component, normal: 0, first: First::Idle },
        })
    });
    let mut used = DAILY_APPLY;
    for line in lines.into_iter().flatten() {
        used = add(used, add(line.normal, line.allowance(params)?)?)?;
    }
    let c = Certificate {
        profile: t.profile,
        first,
        until,
        lines,
        off_roster: Some(0),
        body: Some(DAILY_APPLY),
        earlier: Some(t.prior.checked_sub(used).ok_or_else(limit)?),
        hash_ru: 1_000,
        overhead_ru: 150_000,
    };
    c.quote(params, t)?;
    Ok(c)
}

#[cfg(test)]
pub(in super::super::super) fn fixture(params: &ExecutionParams, a: &Approved, p: &Plan) -> Result<Certificate, Fail> {
    sample(params, Scope::of(a), p.close_slot, p.cutoff)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (ExecutionParams, Scope, Certificate) {
        use chain_tx::{ids, versions};

        let mut r = NetworkRules::v1(ids::NETWORK_ID_CHAIN_1);
        for n in 1..=19 {
            r.version = n;
            r.define(versions::definition(n).unwrap());
            if let Some(params) = versions::entry_params(n) {
                r.apply_params(&params).unwrap();
            }
        }
        let p = ExecutionParams::lone(r);
        let t = Scope {
            branch: [1; 32],
            height: 72,
            at: 144_000,
            principal: [11; 32],
            tx: [2; 32],
            receipt: [3; 32],
            profile: [4; 32],
            rules: 19,
            until: 100,
            prior: 530_000,
            guarantee: 1_470_000,
        };
        let c = sample(&p, t, 80, 100).unwrap();
        (p, t, c)
    }

    #[test]
    fn every_stage_requires_its_own_tag_and_explicit_coverage() {
        let (p, t, c) = setup();
        for (i, kind) in ALL.into_iter().enumerate() {
            assert_eq!(kind as usize, i);
            let mut cut = c;
            cut.lines[i] = None;
            assert!(cut.quote(&p, t).is_err());
            cut.lines[i] = c.lines[(i + 1) % ALL.len()];
            assert!(cut.quote(&p, t).is_err());
        }
        for cut in [
            Certificate { body: None, ..c },
            Certificate { earlier: None, ..c },
            Certificate { off_roster: None, ..c },
            Certificate { first: 100, ..c },
            Certificate { until: 101, ..c },
        ] {
            assert!(cut.quote(&p, t).is_err());
        }
    }

    #[test]
    fn independent_pin_binds_origin_and_split_even_when_totals_match() {
        let (p, t, c) = setup();
        let pin = c.quote(&p, t).unwrap().envelope.calendar;
        assert!(authenticated(&p, t, None, Some(&pin)).is_err());
        assert!(authenticated(&p, t, Some(&c), None).is_err());
        assert!(authenticated(&p, t, Some(&c), Some(&ZERO32)).is_err());
        assert!(authenticated(&p, t, Some(&c), Some(&pin)).is_ok());
        for changed in [
            Scope { branch: [5; 32], ..t },
            Scope { tx: [6; 32], ..t },
            Scope { height: 73, ..t },
            Scope { at: 144_001, ..t },
            Scope { principal: [12; 32], ..t },
            Scope { receipt: [7; 32], ..t },
            Scope { profile: [8; 32], ..t },
            Scope { rules: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..t },
        ] {
            assert!(authenticated(&p, changed, Some(&c), Some(&pin)).is_err());
        }
        let mut swap = c;
        swap.lines[C::Champions as usize].as_mut().unwrap().normal -= 1;
        swap.lines[C::Roster as usize] = Some(Line { component: C::Roster, normal: 1, first: First::Due });
        let extra = declared(&p, C::Roster).unwrap();
        swap.earlier = Some(c.earlier.unwrap() - extra);
        let split = swap.quote(&p, t).unwrap().envelope;
        assert_eq!(split.sum().unwrap(), t.prior);
        assert!(authenticated(&p, t, Some(&swap), Some(&pin)).is_err());
        swap.lines[C::Champions as usize].as_mut().unwrap().normal += 1;
        swap.lines[C::Roster as usize].as_mut().unwrap().normal = 0;
        assert_eq!(swap.quote(&p, t).unwrap().envelope.normal, split.normal);
        assert!(authenticated(&p, t, Some(&swap), Some(&split.calendar)).is_err());
    }

    #[test]
    fn champion_allowance_includes_the_first_notice_only_after_activation() {
        let (prior, _, _) = setup();
        let line = Line { component: C::Champions, normal: 0, first: First::Due };
        assert_eq!(line.allowance(&prior).unwrap(), 13_100);
        let mut rules = prior.rules;
        rules.version = 20;
        rules.define(chain_tx::versions::definition(20).unwrap());
        rules.apply_params(&chain_tx::versions::entry_params(20).unwrap()).unwrap();
        let current = ExecutionParams::lone(rules);
        assert_eq!(line.allowance(&current).unwrap(), 39_200);
    }

    #[test]
    fn declared_maxima_cover_ordinary_tables_and_shared_cursor_work() {
        let (p, _, _) = setup();
        let r = &p.rules;
        let prices = r.prices();
        let cursor = units::block_start().price(prices);
        for (kind, cases) in
            [(C::GrantScan, units::grant_scan_items(prices)), (C::GrantSettle, units::settle_items(prices))]
        {
            let high = cases.iter().map(|case| case.price).max().unwrap();
            assert_eq!(declared(&p, kind).unwrap(), cursor + high);
        }
        let w = crate::decisions::Work::of(prices);
        let reads = 17 + units::vote_check_reads(true, true, 16, true);
        assert_eq!(declared(&p, C::VoteScan).unwrap(), w.scan_check + reads * w.credit_read);
        let h = crate::eth::head::HeadPrices::of(r);
        assert_eq!(declared(&p, C::EthClean).unwrap(), h.step_reads() + h.unit() + h.stop_write());
        for kind in ALL {
            match kind {
                C::Bindings | C::Migration | C::TdhClean | C::Deletion | C::Settle | C::Expiry => {
                    assert!(declared(&p, kind).is_err());
                }
                _ => assert!(declared(&p, kind).unwrap() > 0),
            }
        }
    }

    #[test]
    fn variable_first_units_need_their_own_upper_and_full_floor() {
        let (p, _, _) = setup();
        for component in [C::Deletion, C::Settle, C::Expiry] {
            let min = floor(&p, component).unwrap();
            let check = |first| Line { component, normal: 0, first }.allowance(&p);
            assert!(check(First::Due).is_err());
            assert!(check(First::Upper(min - 1)).is_err());
            assert_eq!(check(First::Upper(min)).unwrap(), min);
            assert!(check(First::PairEnds(0)).is_err());
        }
        let a = crate::attest::AttestPrices::of(&p.rules);
        let clean = |n| Line { component: C::TdhClean, normal: 0, first: First::PairEnds(n) }.allowance(&p);
        assert_eq!(clean(0).unwrap(), a.unit(2));
        assert_eq!(clean(1).unwrap(), a.unit(2) + a.pair_end());
        assert!(clean(u32::MAX).is_err());
    }

    #[test]
    fn migration_and_off_roster_cannot_claim_a_first_unit() {
        let (p, t, c) = setup();
        let check = |component, normal, first| Line { component, normal, first }.allowance(&p);
        assert!(check(C::Migration, 0, First::Due).is_err());
        assert!(check(C::Migration, 0, First::Idle).is_err());
        assert!(check(C::Migration, 600_001, First::WithinBudget).is_err());
        assert_eq!(check(C::Migration, 0, First::WithinBudget).unwrap(), 0);
        assert!(check(C::Merge, 0, First::Idle).is_err());
        assert!(check(C::Bindings, 1, First::Idle).is_err());
        assert!(check(C::Roster, 0, First::WithinBudget).is_err());
        let mut cut = c;
        cut.off_roster = Some(p.rules.off_roster_share().unwrap() + 1);
        assert!(cut.quote(&p, t).is_err());
        cut = c;
        cut.lines[C::Reclaim as usize] = Some(Line {
            component: C::Reclaim,
            normal: declared(&p, C::Reclaim).unwrap() * u64::from(p.rules.reclaim_items_max),
            first: First::Due,
        });
        assert!(cut.quote(&p, t).is_err());
    }

    #[test]
    fn capacity_accepts_exact_equality_and_rejects_overflow_or_lower_limit() {
        let (mut p, t, c) = setup();
        assert_eq!(stock(&p.rules).unwrap(), t.prior + t.guarantee);
        assert!(c.quote(&p, Scope { guarantee: t.guarantee + 1, ..t }).is_err());
        for cut in [
            Certificate { earlier: Some(u64::MAX), ..c },
            Certificate { hash_ru: u64::MAX, ..c },
            Certificate { overhead_ru: u64::MAX, ..c },
            Certificate { body: Some(DAILY_APPLY - 1), ..c },
        ] {
            assert!(cut.quote(&p, t).is_err());
        }
        let mut big = c;
        big.lines[C::Expiry as usize] = Some(Line { component: C::Expiry, normal: 1, first: First::Upper(u64::MAX) });
        assert!(big.quote(&p, t).is_err());
        let mut busy = c;
        busy.lines[C::GrantScan as usize].as_mut().unwrap().first = First::Due;
        assert!(declared(&p, C::GrantScan).unwrap() > t.prior);
        assert!(busy.quote(&p, t).is_err());
        let orig = p.rules.system_work_bps;
        p.rules.system_work_bps = 10_000;
        assert_eq!(stock(&p.rules).unwrap(), CEILING);
        p.rules.system_work_bps = orig - 1;
        assert!(c.quote(&p, t).is_err());
        p.rules.system_work_bps = 10_001;
        assert!(stock(&p.rules).is_err());
        p.rules.system_work_bps = orig;
        p.rules.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert!(stock(&p.rules).is_err());
    }

    #[test]
    fn same_total_cannot_mask_a_stage_overrun_or_out_of_range_slot() {
        let (p, t, c) = setup();
        let z = c.quote(&p, t).unwrap();
        let mut x = SystemRun {
            merge: z.maxima[C::Merge as usize],
            champions: z.maxima[C::Champions as usize],
            ..Default::default()
        };
        let check = |slot, system: &SystemRun| {
            let used = Used { system, body: DAILY_APPLY, earlier: c.earlier.unwrap() };
            z.remaining(slot, &used, t.guarantee)
        };
        assert_eq!(check(80, &x).unwrap(), t.guarantee);
        assert_eq!(check(99, &x).unwrap(), t.guarantee);
        assert!(check(79, &x).is_err());
        assert!(check(100, &x).is_err());
        let total = x.used();
        x.champions -= 1;
        x.roster.work += 1;
        assert_eq!(x.used(), total);
        assert!(check(80, &x).is_err());
        let observed = crate::system::count_work_probe();
        assert!(observed.used() <= total);
        assert!(check(80, &observed).is_err());
    }
}

pub(in super::super::super) mod observed;
