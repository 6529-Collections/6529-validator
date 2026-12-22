//! Conservative admission and execution for an indexed reservation.
//! The chain service allocator must certify these upper bounds over the
//! entire interval, including every mandatory first unit and reserved slot.
//! Earlier use of the system budget never establishes that guarantee.
use super::*;
use crate::system::SystemRun;

const CEILING: u64 = 2_000_000;
const DAILY_APPLY: u64 = 5_000;
const RECORD: u8 = 9;

fn limit() -> Fail {
    Fail::field(codes::LIMIT, 0)
}

#[derive(Clone, Copy)]
pub(in super::super) struct Envelope {
    // Authenticated identity and exclusive interval of the service calendar.
    pub calendar: B32,
    pub profile: B32,
    pub first: u64,
    pub until: u64,
    // Every boundary remembers the mandatory overshoot separately.
    pub normal: u64,
    pub first_units: u64,
    pub body: u64,
    pub earlier: u64,
    pub hash_ru: u64,
    pub overhead_ru: u64,
}

impl Envelope {
    fn sum(&self) -> Result<u64, Fail> {
        self.normal
            .checked_add(self.first_units)
            .and_then(|n| n.checked_add(self.body))
            .and_then(|n| n.checked_add(self.earlier))
            .ok_or_else(limit)
    }
    pub(in super::super) fn seal(&self, receipt: &B32) -> B32 {
        let mut b = b"6529/champion/count-service/v1".to_vec();
        b.extend(receipt);
        b.extend(self.calendar);
        b.extend(self.profile);
        for n in [
            self.first,
            self.until,
            self.normal,
            self.first_units,
            self.body,
            self.earlier,
            self.hash_ru,
            self.overhead_ru,
        ] {
            b.extend(n.to_be_bytes());
        }
        keccak256(&b)
    }
    fn validate(&self, cx: &Cx<'_>, t: &Reservation, p: &Plan, r: Tariff) -> Result<(), Fail> {
        let cap = t.capacity;
        let limit_ru = CEILING.min(cx.params.rules.system_work_ru());
        let prior = self.sum()?;
        let total = prior.checked_add(cap.guaranteed_ru).ok_or_else(limit)?;
        let read = cx.params.rules.prices().read();
        // 143 reads for the worst 63-probe ordinal lookup, seven to open a
        // view, and nine for the close pin. Include the index hashes and a
        // separately priced allowance for the remaining fixed work.
        let base = read
            .checked_mul(159)
            .and_then(|n| n.checked_add(self.hash_ru.checked_mul(70)?))
            .and_then(|n| n.checked_add(self.overhead_ru))
            .ok_or_else(limit)?;
        require(
            self.calendar != ZERO32
                && self.profile == cap.profile
                && self.profile != ZERO32
                && self.first <= p.close_slot
                && p.close_slot < p.cutoff
                && p.cutoff <= self.until
                && self.until <= cap.until
                && self.first_units > 0
                && self.body >= DAILY_APPLY
                && self.hash_ru > 0
                && self.overhead_ru > 0
                && read > 0
                && base <= r.page
                && prior == cap.other_system_ru
                && total <= limit_ru
                && cap.guaranteed_ru > 0,
            codes::LIMIT,
        )?;
        r.terms(p, cap.guaranteed_ru)
    }
}

// Constructed at the ordered boundary after the normal stages, including
// the SYSTEM section. The other committed charges have separate receipts.
pub(in super::super) struct Used<'a> {
    pub system: &'a SystemRun,
    pub body: u64,
    pub earlier: u64,
}
impl Used<'_> {
    pub(in super::super) fn remaining(&self, env: &Envelope, stock: u64) -> Result<u64, Fail> {
        let normal = self.system.used();
        require(
            normal <= env.normal.checked_add(env.first_units).ok_or_else(limit)?
                && self.body <= env.body
                && self.earlier <= env.earlier,
            codes::LIMIT,
        )?;
        stock
            .min(CEILING)
            .checked_sub(normal)
            .and_then(|n| n.checked_sub(self.body))
            .and_then(|n| n.checked_sub(self.earlier))
            .ok_or_else(limit)
    }
}

fn row(id: &B32, seal: &B32) -> Vec<u8> {
    let mut b = tag(PENDING).to_vec();
    b.push(0x89);
    b.extend(id);
    b.extend(seal);
    b
}

// Supplied by the allocator which independently locks capacity before
// approval. Missing coverage never becomes a zero demand forecast.
pub(in super::super) struct Allocation {
    pub bounds: Envelope,
    pub accepted: B32,
}

pub(in super::super) fn reserve(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    allocation: Option<&Allocation>,
) -> Result<B32, Fail> {
    let x = allocation.ok_or_else(limit)?;
    let id = digest(d)?;
    let key = subkey(&id, RECORD);
    require(x.accepted != ZERO32 && x.bounds.seal(&a.receipt) == x.accepted, codes::FIELD_RULE)?;
    x.bounds.validate(cx, &a.reservation, p, r)?;
    atomic(s, |s| {
        require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
        let opened = super::enroll(s, cx, a, d, p, r)?;
        if opened != id {
            return Err(invariant());
        }
        let value = row(&id, &x.accepted);
        s.set(&key, value.clone()).map_err(AccessError::State)?;
        if s.get(&key).map_err(AccessError::State)? != Some(value) {
            return Err(invariant());
        }
        Ok(id)
    })
}

// The count is charged at most its original allocation. A mismatch
// stops the enclosing block overlay; no prior duty is reduced or retried.
pub(in super::super) fn run(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    count: CountInputs<'_, '_>,
    env: &Envelope,
    used: &Used<'_>,
) -> Result<Progress, Fail> {
    let CountInputs { domain: d, snapshot, plan, rate: r, reservation: t } = count;
    let p = *plan;
    let id = digest(d)?;
    let seal = env.seal(&t.commitment(d, &p, r)?);
    if s.get(&subkey(&id, RECORD)).map_err(AccessError::State)? != Some(row(&id, &seal)) {
        return Err(invariant());
    }
    env.validate(cx, t, &p, r)?;
    let left = used.remaining(env, cx.params.rules.system_work_ru())?;
    let cap = t.capacity.guaranteed_ru;
    if cap > left {
        return Err(invariant());
    }
    let before = cx.meter.ru_used();
    atomic(s, |s| {
        let result = scheduled(s, cx, snapshot, p, r, t)?;
        let actual = cx.meter.ru_used().checked_sub(before).ok_or_else(invariant)?;
        if actual > cap || result.expected.vote != id || result.expected.cut != snapshot.cut() {
            return Err(invariant());
        }
        Ok(result)
    })
}

pub(in super::super) mod limits;
