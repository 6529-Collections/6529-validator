//! Admission on the executor's already authenticated inputs. None of these
//! structs are wire formats. The controller must attest the bound profile,
//! assignment, payout choices, capacity and position before calling here.
use super::super::membership::{snapshot::Snapshot, ClosePolicy};
use super::*;

// Receipt identity never depends on prices, cap, payer, or the vote ID.
// Changing any of those cannot re-open the same approved source.
pub(super) fn origin(d: &Domain) -> Vec<u8> {
    let mut bytes = b"6529/champion/count-origin/v1".to_vec();
    bytes.extend(d.network);
    bytes.extend(d.binding.champion);
    bytes.extend(d.binding.source);
    subkey(&keccak256(&bytes), 8)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Position {
    pub branch: B32,
    pub height: u64,
    pub at: u64,
    pub tx: B32,
    pub principal: B32,
}
impl Position {
    fn check(&self, cx: &Cx<'_>) -> Result<(B32, u64), Fail> {
        require(
            self.branch != ZERO32
                && self.height == cx.block.height
                && self.at == cx.block.time_ms
                && self.tx != ZERO32
                && self.tx == *cx.tx_id
                && self.principal != ZERO32
                && self.principal == cx.header.principal,
            codes::FIELD_RULE,
        )?;
        Ok((self.branch, slot(cx, self.at)?))
    }
}

// Bound all independent issuers over the whole closed-open interval.
// Include the opening block and the entire possible crossing prefix.
// A count limit based on the number of ballots alone is inadmissible.
#[derive(Clone, Copy)]
pub(super) struct Capacity {
    pub profile: B32,
    pub rules: u32,
    // First slot at which these guarantees need not hold.
    pub until: u64,
    pub per_slot: u64,
    pub crossing_extra: u64,
    pub crossing_slack: u64,
    pub other_system_ru: u64,
    pub guaranteed_ru: u64,
    pub opening_ru: u64,
    pub opening_limit: u128,
}
impl Capacity {
    fn service(&self, cx: &Cx<'_>, d: &Domain) -> Result<u64, Fail> {
        crossing(cx, d.binding.closes)?
            .checked_add(self.crossing_slack)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(invariant)
    }
    pub(super) fn issuance(&self, first: u64, at: u64, service: u64) -> Option<u64> {
        let n = service.checked_sub(1)?.checked_sub(at)?;
        let upper = n.checked_mul(self.per_slot)?.checked_add(self.crossing_extra)?.checked_add(first)?;
        (upper < u64::MAX).then_some(upper)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Reservation {
    pub capacity: Capacity,
    pub policy: ClosePolicy,
    pub group: B32,
    pub group_version: u32,
    pub before_transactions: bool,
    pub session: B32,
    pub starts: u64,
    pub ends: u64,
    pub deadline: u64,
}

// Digest to be verified by the independent permission and allocation
// producer. A request cannot supply its own approval by computing this.
impl Reservation {
    pub(super) fn commitment(&self, d: &Domain, p: &Plan, r: Tariff) -> Result<B32, Fail> {
        let mut b = b"6529/champion/count-reservation/v1".to_vec();
        let cap = self.capacity;
        for v in [digest(d)?, p.commitment(), cap.profile, self.policy.commitment(), self.group, self.session] {
            b.extend(v)
        }
        b.extend(self.group_version.to_be_bytes());
        b.push(u8::from(self.before_transactions));
        b.extend(cap.rules.to_be_bytes());
        for v in [
            cap.until,
            cap.per_slot,
            cap.crossing_extra,
            cap.crossing_slack,
            cap.other_system_ru,
            cap.guaranteed_ru,
            cap.opening_ru,
            self.starts,
            self.ends,
            self.deadline,
        ] {
            b.extend(v.to_be_bytes());
        }
        b.extend(cap.opening_limit.to_be_bytes());
        b.extend(r.bytes());
        Ok(keccak256(&b))
    }
}

pub(super) struct Approved {
    pub position: Position,
    pub receipt: B32,
    pub reservation: Reservation,
}

mod ordinary_limits;

impl Authority for Approved {
    fn placement(&self, _: &dyn StateWrite, cx: &Cx<'_>) -> Result<(B32, u64), Fail> {
        self.position.check(cx)
    }
    fn authorize(&self, s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, p: &Plan, r: Tariff) -> Result<Coverage, Fail> {
        if p.per_slot == 0 {
            return ordinary_limits::authorize(self, s, cx, d, p, r);
        }
        // The previous calendar is reachable only from its reference fixtures.
        #[cfg(test)]
        return self.reference_coverage(s, cx, d, p, r);
        #[cfg(not(test))]
        Err(Fail::field(codes::FIELD_RULE, 0))
    }
    fn eligible(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &Domain, _: &B32) -> Result<(), Fail> {
        Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0))
    }
}

#[cfg(test)]
impl Approved {
    fn reference_coverage(
        &self,
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        d: &Domain,
        p: &Plan,
        r: Tariff,
    ) -> Result<Coverage, Fail> {
        let (_, at) = self.position.check(cx)?;
        let terms = self.reservation;
        let c = terms.capacity;
        let first = c.service(cx, d)?;
        let budget = c.guaranteed_ru.checked_add(c.other_system_ru).ok_or_else(invariant)?;
        let payment = p.required().ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
        require(
            self.receipt != ZERO32
                && self.receipt == terms.commitment(d, p, r)?
                && terms.policy.commitment() == d.policy
                && terms.policy.terms != ZERO32
                && terms.group != ZERO32
                && terms.group_version != 0
                && terms.session != ZERO32
                && c.profile != ZERO32
                && c.rules == cx.params.rules.version
                && c.until >= p.cutoff
                && c.per_slot > 0
                && c.opening_ru > 0
                && c.opening_ru <= cx.header.max_work
                && p.close_slot == first
                && p.owner == self.position.principal
                && p.bound < u64::MAX
                && p.commitment() == d.plan
                && payment <= c.opening_limit
                && budget <= cx.params.rules.system_work_ru()
                && terms.starts < terms.ends
                && terms.deadline <= d.binding.expires,
            codes::FIELD_RULE,
        )?;
        let read = cx.params.rules.prices().read();
        let lane_cost = read.checked_mul(7).ok_or_else(invariant)?;
        let pair_cost = read.checked_mul(3).ok_or_else(invariant)?;
        require(
            r.page >= lane_cost
                && r.lookup_limit >= lane_cost
                && r.pair >= pair_cost
                && r.page.checked_add(r.pair).is_some_and(|work| work <= c.guaranteed_ru),
            codes::LIMIT,
        )?;
        let upper = c.issuance(counter_end(s)? - 1, at, first).ok_or_else(invariant)?;
        require(p.bound >= upper, codes::LIMIT)?;
        Ok(Coverage {
            issuance_limit: upper,
            lane_ru: c.guaranteed_ru,
            starts_ms: terms.starts,
            ends_ms: terms.ends,
            request_deadline_ms: terms.deadline,
        })
    }
}

pub(super) fn record(id: &B32, receipt: &B32) -> Vec<u8> {
    let mut bytes = tag(PENDING).to_vec();
    bytes.push(0x88);
    bytes.extend(id);
    bytes.extend(receipt);
    bytes
}

pub(super) fn enroll_ordinary(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
) -> Result<B32, Fail> {
    require(ordinary_limits::terms(&cx.params.rules, p, &a.reservation), codes::FIELD_RULE)?;
    enroll(s, cx, a, d, p, r)
}

// Retain the authorization with the reservation. All writes, including
// both lane indexes and the reserve debit, must survive or fail together.
pub(super) fn enroll(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
) -> Result<B32, Fail> {
    joint(cx)?;
    let key = origin(d);
    let _ = a.position.check(cx)?;
    check_fee(cx)?;
    cx.meter.add(a.reservation.capacity.opening_ru)?;
    atomic(s, |s| {
        require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
        let id = open(s, cx, a, d, p, r)?;
        indexed::retain(s, &id, &a.reservation)?;
        let bytes = record(&id, &a.receipt);
        s.set(&key, bytes.clone()).map_err(AccessError::State)?;
        if s.get(&key).map_err(AccessError::State)? != Some(bytes) {
            return Err(invariant());
        }
        Ok(id)
    })
}

fn confirmed(s: &dyn StateWrite, d: &Domain, p: &Plan, r: Tariff, terms: &Reservation) -> Result<B32, Fail> {
    let id = digest(d)?;
    let receipt = terms.commitment(d, p, r)?;
    if s.get(&origin(d)).map_err(AccessError::State)? != Some(record(&id, &receipt)) {
        return Err(invariant());
    }
    check_book(s, &id, d, p, r)?;
    Ok(id)
}

pub(super) struct Voter {
    pub position: Position,
    pub vote: B32,
    // Current, independently attested group and role clearance. These facts
    // are never provided by an account submitting a choice.
    pub policy: B32,
    pub group: B32,
    pub version: u32,
    pub role_excluded: bool,
}
impl Authority for Voter {
    fn placement(&self, _: &dyn StateWrite, cx: &Cx<'_>) -> Result<(B32, u64), Fail> {
        self.position.check(cx)
    }
    fn authorize(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &Domain, _: &Plan, _: Tariff) -> Result<Coverage, Fail> {
        Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0))
    }
    fn eligible(&self, s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, who: &B32) -> Result<(), Fail> {
        self.position.check(cx)?;
        require(
            self.vote == digest(d)?
                && self.position.principal == *who
                && self.policy == d.policy
                && self.group != ZERO32
                && self.version != 0
                && !self.role_excluded,
            codes::NOT_AUTHORIZED_FOR_OBJECT,
        )?;
        let group = chain_tx::wave_ops::GroupRef { group_id: self.group, version: self.version };
        let mut reader = crate::waves::Reader::for_principal(
            *who,
            cx.block.time_ms,
            cx.params.rules.prices().read(),
            cx.tdh,
            cx.meter,
        );
        require(reader.is_member(s, &group, false)?, codes::NOT_AUTHORIZED_FOR_OBJECT)
    }
}

#[derive(Clone, Copy)]
pub(super) struct OpeningInputs<'a> {
    pub approved: &'a Approved,
    pub domain: &'a Domain,
    pub plan: &'a Plan,
    pub rate: Tariff,
    pub schedule: &'a chain_tx::schedule::Schedule,
}

#[derive(Clone, Copy)]
pub(super) struct CountInputs<'d, 'a> {
    pub domain: &'d Domain,
    pub snapshot: &'a Snapshot,
    pub plan: &'a Plan,
    pub rate: Tariff,
    pub reservation: &'a Reservation,
}

pub(super) fn submit(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    v: &Voter,
    d: &Domain,
    (p, r): (&Plan, Tariff),
    terms: &Reservation,
    body: &Value,
) -> Result<(), Fail> {
    joint(cx)?;
    check_fee(cx)?;
    confirmed(s, d, p, r, terms)?;
    require(v.group == terms.group && v.version == terms.group_version, codes::NOT_AUTHORIZED_FOR_OBJECT)?;
    vote(s, cx, v, d, p, r, body)
}

// Only a retained ordinary count can cross the action cut. A new
// payment must still use the current signing rule and live authority.
pub(super) fn payment_profile(cx: &Cx<'_>, d: &Domain, p: &Plan, terms: &Reservation) -> bool {
    let rules = &cx.params.rules;
    let opening = terms.capacity.rules;
    opening == rules.version
        || (d.carries_opening(rules, opening, cx.block.time_ms)
            && cx.header.rule_version == rules.version
            && ordinary::direct(p)
            && ordinary_limits::terms(rules, p, terms))
}

fn check_clock(cx: &Cx<'_>, p: &Plan, terms: &Reservation, payment: Option<&Domain>) -> Result<u64, Fail> {
    joint(cx)?;
    let at = slot(cx, cx.block.time_ms)?;
    require(
        payment.map_or(cx.params.rules.version == terms.capacity.rules, |d| payment_profile(cx, d, p, terms))
            && p.close_slot <= at
            && at < p.cutoff
            && at < terms.capacity.until,
        codes::FIELD_RULE,
    )?;
    Ok(at)
}

// The payload identifies a checkpoint only. Membership, vote and tariff
// all come from the retained view and the authorized opening.
pub(super) fn advance(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    snapshot: &Snapshot,
    p: Plan,
    r: Tariff,
    terms: &Reservation,
    wanted: Expected,
) -> Result<Progress, Fail> {
    if p.per_slot == 0 {
        joint(cx)?;
        require(
            ordinary_limits::terms(&cx.params.rules, &p, terms) && slot(cx, cx.block.time_ms)? >= p.close_slot,
            codes::FIELD_RULE,
        )?;
        check_fee(cx)?;
        // The original deadline still governs PAY. A delayed count consumes
        // the identical retained cut, even after that payment has expired.
        snapshot.check_paid_plan(
            cx,
            terms.capacity.profile,
            terms.capacity.rules,
            (terms.group, terms.group_version),
            terms.before_transactions,
            p.close_slot,
        )?;
    } else {
        check_clock(cx, &p, terms, None)?;
        check_fee(cx)?;
        snapshot.check_plan(
            cx,
            terms.capacity.profile,
            terms.capacity.rules,
            (terms.group, terms.group_version),
            terms.before_transactions,
            p.close_slot,
        )?;
    }
    let view = snapshot.view(cx.meter)?;
    let id = confirmed(s, view.ledger().domain(), &p, r, terms)?;
    require(wanted.vote == id && wanted.cut == snapshot.cut(), codes::FIELD_RULE)?;
    volunteer(s, cx, &view, p, r, wanted)
}

// The executor supplies the snapshot for the vote indexed at this
// exact slot. An idle slot or dispatch can never run a count portion.
#[cfg(test)]
pub(super) fn scheduled(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    snapshot: &Snapshot,
    p: Plan,
    r: Tariff,
    terms: &Reservation,
) -> Result<Progress, Fail> {
    let at = check_clock(cx, &p, terms, None)?;
    if cx.fee.is_some() {
        return Err(invariant());
    }
    let item = lane::index::due(s, &cx.params.network_id, at)?.ok_or_else(invariant)?;
    let lane::index::Kind::Page(index) = item.kind else {
        return Err(invariant());
    };
    snapshot.check_plan(
        cx,
        terms.capacity.profile,
        terms.capacity.rules,
        (terms.group, terms.group_version),
        terms.before_transactions,
        p.close_slot,
    )?;
    let view = snapshot.view(cx.meter)?;
    let id = confirmed(s, view.ledger().domain(), &p, r, terms)?;
    if item.id != id || item.allocation != p.allocation {
        return Err(invariant());
    }
    fallback(s, cx, &view, p, r, index)
}

pub(super) fn payment<A: session::Evidence>(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    count: CountInputs<'_, '_>,
    evidence: &A,
) -> Result<session::Checked, Fail> {
    let CountInputs { domain: d, snapshot, plan: p, rate: r, reservation: terms } = count;
    check_clock(cx, p, terms, Some(d))?;
    confirmed(s, d, p, r, terms)?;
    // A missed close selects the authenticated parent for an ordinary
    // paid count. PAY must check that same selection and the original
    // cutoff. Preserve the scheduled service and all deployed profiles.
    let check = if chain_tx::actions::active(&cx.params.rules) && ordinary::direct(p) {
        require(ordinary_limits::terms(&cx.params.rules, p, terms), codes::FIELD_RULE)?;
        Snapshot::check_paid_plan
    } else {
        Snapshot::check_plan
    };
    check(
        snapshot,
        cx,
        terms.capacity.profile,
        terms.capacity.rules,
        (terms.group, terms.group_version),
        terms.before_transactions,
        p.close_slot,
    )?;
    let view = snapshot.view(cx.meter)?;
    if view.ledger().domain() != d {
        return Err(invariant());
    }
    let done = Cursor::read(s, d, &digest(d)?)?;
    let (issued, distinct) = view.ledger().counts();
    if done.cut != snapshot.cut()
        || done.tally.counts() != (issued, distinct)
        || done.outcome != next_result(&done.tally, d, issued, distinct)?
    {
        return Err(invariant());
    }
    let result = session::check(s, cx, d, p, r, evidence)?;
    require(result.reservation == terms.session && result.session != ZERO32, codes::NOT_AUTHORIZED_FOR_OBJECT)?;
    Ok(result)
}

#[cfg(test)]
pub(super) mod calendar;

pub(super) mod issuance;

pub(crate) mod indexed;
pub(crate) mod issuer;
