//! Private post-SYSTEM rehearsal. The controller must supply the selected
//! parent, accepted plan, independent demand pin, and successful prefix.
//! There is no live caller or production initializer. All new state I/O
//! and report verification still need work and growth pricing.

use self::ledger::{Book, Claim, Demand, Fault, Kind};
use super::*;
use chain_tx::schedule::{schedule_root, Schedule};

mod ledger;

fn stop(reason: Fault) -> Fail {
    match reason {
        Fault::State(e) => AccessError::State(e).into(),
        Fault::Capacity | Fault::Absent => limit(),
        _ => invariant(),
    }
}

fn active(cx: &Cx<'_>, schedule: &Schedule, until: u64) -> Result<(u64, B32), Fail> {
    let at = slot(cx, cx.block.time_ms)?;
    let rules = schedule.rules_at(at).ok_or_else(limit)?;
    let last = until.checked_sub(1).ok_or_else(limit)?;
    let profile = schedule_root(schedule.activated(at));
    let params = &cx.params.rules;
    let activation = schedule.entries().first().ok_or_else(limit)?.activation_time_ms;
    require(
        at <= last
            && profile != ZERO32
            && schedule_root(schedule.activated(last)) == profile
            && schedule.slot_start_ms(last).is_some()
            && schedule.slot_start_ms(at) == Some(cx.block.time_ms)
            && activation / chain_tx::rules::DAY_MS == u64::from(cx.params.activation_day)
            && rules.version == params.version
            && rules.network_id == params.network_id
            && chain_tx::params::params_hash(&rules.params()) == chain_tx::params::params_hash(&params.params())
            && stock(rules)? == stock(params)?,
        codes::FIELD_RULE,
    )?;
    Ok((at, profile))
}

// Always called inside the enclosing overlay. Reopen the complete counted
// prefix including the existing lane and calendar records before returning.
fn put(s: &mut dyn StateWrite, old: Option<&Book>, book: &Book) -> Result<(), Fail> {
    book.validate().map_err(stop)?;
    for (i, value) in book.rows().into_iter().enumerate() {
        let was = old.and_then(|v| v.claims.get(i));
        if was == book.claims.get(i) {
            continue;
        }
        let k = ledger::row_key(&book.network, i as u8);
        if was.is_none() && s.get(&k).map_err(AccessError::State)?.is_some() {
            return Err(invariant());
        }
        s.set(&k, value).map_err(AccessError::State)?;
    }
    let head = ledger::head_key(&book.network);
    s.set(&head, book.header()).map_err(AccessError::State)?;
    if Book::read(&*s, &book.network).map_err(stop)? != *book {
        return Err(invariant());
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super::super::super) struct Prior {
    pub id: B32,
    pub seal: B32,
    pub first: u64,
    pub until: u64,
    pub amount: u64,
}

// A missing cut never authorizes zero predecessors. The existing count lane
// must already be independently initialized, indexed and empty. This fixture
// accepts an explicit mock cut only, including when the interval list is [].
#[cfg(test)]
pub(in super::super::super::super::super) fn fixture(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    sched: &Schedule,
    tail: u64,
    until: u64,
    cut: Option<(B32, &[Prior])>,
) -> Result<(), Fail> {
    let (origin, rows) = cut.ok_or_else(limit)?;
    require(rows.len() <= ledger::LIMIT, codes::LIMIT)?;
    let (at, profile) = active(cx, sched, until)?;
    let book = Book {
        origin,
        profile,
        first: at,
        until,
        cursor: at,
        network: cx.params.rules.network_id,
        lane_start: tail,
        height: cx.block.height,
        stock: stock(&cx.params.rules)?,
        claims: rows
            .iter()
            .map(|r| Claim {
                id: r.id,
                pin: r.seal,
                amount: r.amount,
                first: r.first,
                end: r.until,
                ..Claim::default()
            })
            .collect(),
    };
    atomic(s, |s| {
        require(s.get(&ledger::head_key(&book.network)).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
        put(s, None, &book)
    })
}

// Preserve the original opening debit and all of its preconditions. Both
// reservation records, the ordinal and the retained lock commit together.
#[allow(clippy::too_many_arguments)]
pub(in super::super::super::super::super) fn reserve(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    sched: &Schedule,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    proof: Option<&Certificate>,
    expected: Option<&B32>,
) -> Result<B32, Fail> {
    let grant = issue(cx, a, d, p, r, proof, expected)?;
    let z = authenticated(cx.params, Scope::of(a), proof, expected)?;
    let e = grant.bounds;
    atomic(s, |s| {
        let old = Book::read(&*s, &d.network).map_err(stop)?;
        let (at, profile) = active(cx, sched, old.until)?;
        let tail = old.tail().map_err(stop)?;
        require(
            old.claims.len() < ledger::LIMIT
                && old.height == cx.block.height
                && old.cursor == at
                && old.stock == z.stock
                && old.profile == profile
                && e.profile == profile
                && e.until <= old.until
                && e.calendar == z.envelope.calendar
                && lane::allocation(&d.network, p, tail)? == p.allocation,
            codes::LIMIT,
        )?;
        // Its approved envelope covers the whole interval, including
        // waiting and signing gaps. No quiet gap may hide a predecessor.
        require(old.peak(e.first, e.until).map_err(stop)? <= e.earlier, codes::LIMIT)?;
        // lane::allocation above checked the divisor and one page per slot.
        let first = tail.max(p.close_slot);
        let end = add(first, p.bound.div_ceil(p.pairs).max(1))?;
        let last = end.checked_sub(1).ok_or_else(invariant)?;
        let dispatch = end.max(add(add(last, p.proof_slots)?.max(p.session_start), p.signing_slots)?);
        require(e.first <= first && dispatch < p.cutoff && p.cutoff <= e.until, codes::LIMIT)?;
        let mut next = old.clone();
        let id = digest(d)?;
        next.claims.push(Claim {
            id,
            first,
            end,
            dispatch,
            pin: grant.accepted,
            allocation: p.allocation,
            amount: a.reservation.capacity.guaranteed_ru,
            earlier: e.earlier,
            upper: Demand { stages: z.maxima, walk: z.walk, body: e.body },
            cancelled: 0,
            missed: 0,
        });
        next.validate().map_err(stop)?;
        let opened = super::super::super::reserve(s, cx, a, d, p, r, Some(&grant))?;
        if opened != id {
            return Err(invariant());
        }
        put(s, Some(&old), &next)?;
        Ok(id)
    })
}

// This only records observation of an independently accepted cancellation
// at the current position. It neither grants one nor refunds a reserve.
#[cfg(test)]
pub(in super::super::super::super::super) fn cancelled(
    s: &mut dyn StateWrite,
    net: &B32,
    at: u64,
    id: &B32,
) -> Result<(), Fail> {
    atomic(s, |s| {
        let old = Book::read(&*s, net).map_err(stop)?;
        require(old.cursor == at, codes::FIELD_RULE)?;
        let mut next = old.clone();
        let row = next.claims.iter_mut().find(|r| r.id == *id).ok_or_else(limit)?;
        require(row.cancelled == 0 && at < row.dispatch.max(row.end), codes::FIELD_RULE)?;
        row.cancelled = at;
        put(s, Some(&old), &next)
    })
}

pub(in super::super::super::super::super) struct Page<'a> {
    pub snapshot: &'a Snapshot,
    pub approved: &'a Approved,
    pub domain: &'a Domain,
    pub plan: &'a Plan,
    pub rate: Tariff,
    pub proof: Option<&'a Certificate>,
    pub expected: Option<&'a B32>,
}

// The controller obtains these from the actual earlier consumers at this
// position. An aggregate from the request cannot prove unit-by-unit spend.
#[derive(Clone, Copy)]
pub(in super::super::super::super::super) struct Spent {
    pub id: B32,
    pub seal: B32,
    pub slot: u64,
    pub height: u64,
    pub ru: u64,
}

fn preceding(old: &Book, slot: u64, height: u64, receipts: Option<&[Spent]>) -> Result<u64, Fail> {
    let supplied = receipts.ok_or_else(limit)?;
    require(supplied.len() <= ledger::LIMIT, codes::LIMIT)?;
    let mut n = 0;
    let mut charged = 0;
    for r in &old.claims {
        if !r.prior() || !(r.first..r.end).contains(&slot) {
            continue;
        }
        // An obligation moved earlier or later by its controller still
        // has to give an exact receipt. Use its permanent ID, not order.
        let mut matches = supplied.iter().filter(|x| x.id == r.id);
        let got = matches.next().ok_or_else(limit)?;
        require(
            matches.next().is_none()
                && got.seal == r.pin
                && got.slot == slot
                && got.height == height
                && got.ru <= r.amount
                && (r.cancelled == 0 || got.ru == 0),
            codes::LIMIT,
        )?;
        charged = add(charged, got.ru)?;
        n += 1;
    }
    require(n == supplied.len(), codes::LIMIT)?;
    Ok(charged)
}

pub(in super::super::super::super::super) struct PrefixAt<'a> {
    pub parent: &'a dyn chain_state::StateView,
    pub parent_slot: u64,
    pub schedule: &'a Schedule,
    pub system: &'a SystemRun,
    pub items_work: u64,
    pub receipts: Option<&'a [Spent]>,
}

pub(in super::super::super::super::super) struct Observation {
    pub vote: B32,
    pub earlier: u64,
    pub held: u64,
    pub cancelled: u64,
    pub missed: u64,
    pub dispatch_held: bool,
    pub progress: Option<Progress>,
}

// Check the same prefix in a detached execution overlay. The enclosing
// block owns its state and discards these effects on any later failure.
// The frame projection by itself is insufficient to enter the count.
pub(in super::super::super::super::super) fn consume(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    prefix: Option<&PrefixAt<'_>>,
    page: Option<&Page<'_>>,
) -> Result<Observation, Fail> {
    let x = prefix.ok_or_else(limit)?;
    require(cx.fee.is_none(), codes::FIELD_RULE)?;
    let actual = Demand::of(x.system, x.items_work).map_err(stop)?;
    let rules = &cx.params.rules;
    let net = &rules.network_id;
    let old = Book::read(x.parent, net).map_err(stop)?;
    let (now, profile) = active(cx, x.schedule, old.until)?;
    let (next, at) = old.project(rules, profile, x.parent_slot, now, cx.block.height, &actual).map_err(stop)?;
    let spent = preceding(&old, now, cx.block.height, x.receipts)?;
    require(spent <= old.peak(now, add(now, 1)?).map_err(stop)?, codes::LIMIT)?;
    atomic(s, |s| {
        if Book::read(&*s, net).map_err(stop)? != old {
            return Err(invariant());
        }
        let kind = match at.kind {
            Kind::Page(n) => Some(lane::index::Kind::Page(n)),
            Kind::Dispatch => Some(lane::index::Kind::Dispatch),
            Kind::Idle => None,
        };
        // Before the lane origin there can be no due page or payment.
        let due = if now < old.lane_start { None } else { lane::index::due(&*s, net, now)? };
        if due.map(|d| (d.id, d.allocation, d.kind)) != kind.map(|k| (at.id, at.allocation, k)) {
            return Err(invariant());
        }
        let runnable = matches!(at.kind, Kind::Page(_)) && at.missed == 0 && at.cancelled == 0;
        if runnable != page.is_some() {
            return Err(limit());
        }
        let progress = if let Some(y) = page {
            let env = crate::params::Env {
                block: *cx.block,
                params: cx.params,
                tdh: cx.tdh,
                entry_ordinal: cx.entry_ordinal,
            };
            let transient = Prefix {
                state: &*s,
                env: &env,
                slot: now,
                profile,
                system: x.system,
                system_items_work: x.items_work,
                earlier_actual: Some(spent),
            };
            let room = available(Some(&transient), cx, y.approved, y.domain, y.plan, y.rate, y.proof, y.expected)?;
            if room.vote != at.id
                || room.slot != at.slot
                || room.seal != at.seal
                || room.allocation != at.allocation
                || room.authorized_ru != at.reserved
                || room.balance.remaining != at.available_before_count
                || room.balance.earlier_held != at.earlier
                || Kind::Page(room.page) != at.kind
            {
                return Err(invariant());
            }
            let b = authenticated(cx.params, Scope::of(y.approved), y.proof, y.expected)?;
            let usage = Used { system: x.system, body: x.items_work, earlier: at.earlier };
            Some(super::super::super::run(
                s,
                cx,
                CountInputs {
                    domain: y.domain,
                    snapshot: y.snapshot,
                    plan: y.plan,
                    rate: y.rate,
                    reservation: &y.approved.reservation,
                },
                &b.envelope,
                &usage,
            )?)
        } else {
            None
        };
        put(s, Some(&old), &next)?;
        Ok(Observation {
            vote: at.id,
            earlier: at.earlier,
            held: at.reserved,
            cancelled: at.cancelled,
            missed: at.missed,
            // A reservation only. No settlement or signature right.
            dispatch_held: at.kind == Kind::Dispatch,
            progress,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory() -> Book {
        Book {
            network: [1; 32],
            profile: [2; 32],
            origin: [3; 32],
            first: 5,
            until: 120,
            cursor: 5,
            height: 2,
            lane_start: 6,
            stock: 10_000,
            claims: vec![],
        }
    }

    fn earlier(id: u8, first: u64, end: u64, amount: u64) -> Claim {
        Claim { id: [id; 32], pin: [id + 1; 32], first, end, amount, ..Default::default() }
    }

    #[test]
    fn an_unordered_interval_sweep_matches_each_slot_without_adding_disjoint_peaks() {
        let mut b = inventory();
        b.claims = vec![
            earlier(10, 70, 115, 500),
            earlier(11, 60, 70, 250),
            earlier(12, 2, 30, 600),
            earlier(13, 25, 60, 50),
            earlier(14, 27, 75, 200),
        ];
        b.validate().unwrap();
        for start in 5..120 {
            for end in start + 1..=120 {
                let brute = (start..end)
                    .map(|slot| {
                        b.claims.iter().filter(|r| (r.first..r.end).contains(&slot)).map(|r| r.amount).sum::<u64>()
                    })
                    .max()
                    .unwrap();
                assert_eq!(b.peak(start, end).unwrap(), brute);
            }
        }
        assert_eq!(b.peak(5, 120).unwrap(), 850);
        b.claims.reverse();
        assert_eq!(b.peak(5, 120).unwrap(), 850);
        b.claims[0].amount = u64::MAX;
        assert!(b.validate().is_err());
    }

    #[test]
    fn each_of_the_twenty_two_charge_positions_is_required_including_late_passes() {
        let mut x =
            SystemRun { merge: 2_400, votes: 11, grants: 12, off_roster: 14, fences: (31, 43), ..Default::default() };
        x.queue.work = 13;
        x.payment_migration.work = 15;
        x.reclaim.work = 16;
        x.deadlines.work = 17;
        x.marks.work = 18;
        let d = Demand::of(&x, 5_000).unwrap();
        assert_eq!(d.stages, measured(&x));
        assert_eq!((d.stages[10], d.stages[11]), (12, 11));
        assert_eq!(d.total().unwrap(), x.used() + 5_000);
        let mut b = inventory();
        b.claims =
            vec![Claim { upper: d, allocation: [7; 32], dispatch: 61, earlier: 50, ..earlier(10, 10, 60, 1_000) }];
        b.validate().unwrap();
        for i in 0..22 {
            let mut fault = d;
            fault.stages[i] += 1;
            fault.body -= 1;
            assert_eq!(fault.total().unwrap(), d.total().unwrap());
            assert!(!d.covers(&fault));
        }
        x.deadlines.work = u64::MAX;
        assert!(Demand::of(&x, 0).is_err());
    }

    #[test]
    fn retained_rows_have_a_hard_limit_and_the_first_unused_slot_is_exclusive() {
        let mut b = inventory();
        b.claims = (0..ledger::LIMIT).map(|i| earlier(20 + i as u8, 6, 7, 1)).collect();
        b.validate().unwrap();
        assert_eq!(b.header().len(), 183);
        assert!(b.rows().iter().all(|r| r.len() == 351));
        b.claims.push(earlier(40, 6, 7, 1));
        assert!(b.validate().is_err());
        b.claims.pop();
        let mut d = Demand { body: 5_000, ..Default::default() };
        d.stages[7] = 2_400;
        let count = Claim { upper: d, allocation: [3; 32], dispatch: 17, ..earlier(45, 7, 16, 2_600) };
        b.claims = vec![count, Claim { upper: d, allocation: [4; 32], dispatch: 28, ..earlier(50, 18, 27, 2_600) }];
        b.validate().unwrap();
        b.claims[0].cancelled = 5;
        b.claims[1].first = 17;
        assert!(b.validate().is_err());
        b.claims[1].first = 18;
        b.claims[1].dispatch = b.until;
        assert!(b.validate().is_err());
        b.claims[1].dispatch = 28;
        b.claims[0].amount += 1;
        assert!(b.validate().is_err());
    }

    #[test]
    fn independent_predecessor_receipts_cannot_trade_capacity_or_repeat_an_ordinal() {
        let mut b = inventory();
        b.claims = vec![earlier(10, 5, 20, 40), earlier(11, 6, 22, 20)];
        b.validate().unwrap();
        let receipt = |r: &Claim| Spent { id: r.id, seal: r.pin, slot: 10, height: 3, ru: r.amount };
        let first = receipt(&b.claims[0]);
        let second = receipt(&b.claims[1]);
        let check = |a, z| preceding(&b, 10, 3, Some(&[a, z]));
        assert_eq!(check(second, first).unwrap(), 60);
        assert!(check(second, second).is_err());
        assert!(check(Spent { ru: 41, ..first }, Spent { ru: 19, ..second }).is_err());
        assert!(check(first, Spent { slot: 9, ..second }).is_err());
        assert!(check(first, Spent { height: 2, ..second }).is_err());
        assert!(check(first, Spent { seal: first.seal, ..second }).is_err());
        assert!(preceding(&b, 10, 3, Some(&[first])).is_err());
        assert!(preceding(&b, 10, 3, None).is_err());
        b.claims[0].cancelled = 5;
        assert!(preceding(&b, 10, 3, Some(&[second, first])).is_err());
        let zero = Spent { ru: 0, ..first };
        assert_eq!(preceding(&b, 10, 3, Some(&[second, zero])).unwrap(), 20);
        assert_eq!(b.peak(10, 11).unwrap(), 60);
        assert_eq!(preceding(&b, 22, 4, Some(&[])).unwrap(), 0);
        assert!(preceding(&b, 22, 4, None).is_err());
    }
}

pub(in super::super::super::super::super) mod demand;
