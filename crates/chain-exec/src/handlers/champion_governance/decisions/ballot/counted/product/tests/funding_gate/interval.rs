//! Isolated exercise of the funded ordered fixture. Previous work,
//! capacity pins, actor evidence and system values are synthetic. These
//! tests mutate only the in-memory state owned by each fixture.
use super::super::super::super::membership::{
    conflict_key,
    snapshot::{
        ordered,
        tests::{clock, point},
        Evidence, Placement, Point,
    },
};
use super::calendar::limits::{observed::interval as service, Certificate};
use super::*;
use crate::system::SystemRun;
use crate::{
    params::EpochClock,
    tdh::TdhLeaf,
    typed::{BoundAt, Meta},
};
use chain_tx::schedule::{schedule_root, Schedule};
use std::sync::Arc;

fn inputs(schedule: &Schedule, base: u64) -> (State, Example, Approved) {
    let time = |offset: u64| schedule.slot_start_ms(base + offset).unwrap();
    let mut params = Params::new(schedule.rules_at(base).unwrap().clone());
    params.epochs = EpochClock::of(schedule).unwrap();
    params.activation_day = u32::try_from(schedule.entries()[0].activation_time_ms / DAY_MS).unwrap();
    let (s, mut x, mut a, _) = funded_on(setup_on(example_on(params, base)));
    x.d.binding.opens = time(0);
    x.d.binding.closes = time(7);
    x.d.binding.expires = time(21);
    a.position.at = time(0);
    a.reservation.capacity.profile = schedule_root(schedule.activated(base));
    a.reservation.starts = time(7);
    a.reservation.ends = time(22);
    a.reservation.deadline = time(20);
    a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
    (s, x, a)
}

fn at(schedule: &Schedule, slot: u64, height: u64) -> Block {
    Block { height, time_ms: schedule.slot_start_ms(slot).unwrap() }
}

fn prior(x: &Example, amount: u64) -> service::Prior {
    service::Prior { id: [202; 32], seal: [203; 32], first: x.base + 2, until: x.p.cutoff, amount }
}

fn init(s: &mut State, x: &Example, sched: &Schedule, prior: Option<&[service::Prior]>) -> Result<(), Fail> {
    x.execute(s, OWNER, at(sched, x.base, x.base), true, 1_000_000, |s, cx| {
        service::fixture(s, cx, sched, x.base + 1, x.p.cutoff, prior.map(|rows| ([201; 32], rows)))
    })
}

fn book(
    s: &mut State,
    x: &Example,
    sched: &Schedule,
    a: &Approved,
    proof: &Certificate,
    expected: Option<&B32>,
) -> Result<B32, Fail> {
    x.execute(s, OWNER, at(sched, x.base, x.base), true, 1_000_000, |s, cx| {
        service::reserve(s, cx, sched, a, &x.d, &x.p, x.rate, Some(proof), expected)
    })
}

fn open(s: &mut State, x: &Example, sched: &Schedule, a: &Approved) -> (Certificate, B32) {
    let proof = calendar::limits::fixture(&x.params, a, &x.p).unwrap();
    let expected = proof.commitment(&x.params, a).unwrap();
    init(s, x, sched, Some(&[prior(x, proof.earlier.unwrap())])).unwrap();
    assert_eq!(book(s, x, sched, a, &proof, Some(&expected)).unwrap(), x.id());
    assert_eq!(x.locked(s), x.p.required().unwrap());
    (proof, expected)
}

fn quiet(x: &Example) -> SystemRun {
    SystemRun { merge: x.params.rules.prices().absent(), ..Default::default() }
}

#[allow(clippy::too_many_arguments)]
fn observe(
    s: &mut State,
    x: &Example,
    slot: u64,
    height: u64,
    before: &State,
    prefix: (&Schedule, u64, &SystemRun, u64, Option<u64>),
    page: Option<&service::Page<'_>>,
) -> Result<service::Observation, Fail> {
    let (schedule, parent_slot, system, items_work, earlier_actual) = prefix;
    let held = prior(x, 0);
    let receipts = earlier_actual.map(|ru| {
        if (held.first..held.until).contains(&slot) {
            vec![service::Spent { id: held.id, seal: held.seal, slot, height, ru }]
        } else {
            vec![]
        }
    });
    x.execute(s, OWNER, at(schedule, slot, height), false, 1_470_000, |s, cx| {
        let input = service::PrefixAt {
            parent: before,
            parent_slot,
            schedule,
            system,
            items_work,
            receipts: receipts.as_deref(),
        };
        service::consume(s, cx, Some(&input), page)
    })
}

#[test]
fn no_implicit_origin_and_no_admission_from_the_request_alone() {
    let (schedule, base) = clock();
    let (mut s, x, a) = inputs(&schedule, base);
    let proof = calendar::limits::fixture(&x.params, &a, &x.p).unwrap();
    let expected = proof.commitment(&x.params, &a).unwrap();
    assert!(init(&mut s, &x, &schedule, None).is_err());
    assert!(book(&mut s, &x, &schedule, &a, &proof, Some(&expected)).is_err());
    init(&mut s, &x, &schedule, Some(&[])).unwrap();
    assert!(init(&mut s, &x, &schedule, Some(&[])).is_err());
    for pin in [None, Some(&[234; 32])] {
        assert!(book(&mut s, &x, &schedule, &a, &proof, pin).is_err());
    }
    let reached = std::cell::Cell::new(false);
    let aborted: Result<(), Fail> = x.execute(&mut s, OWNER, at(&schedule, base, base), true, 1_000_000, |s, cx| {
        atomic(s, |s| {
            let opened = service::reserve(s, cx, &schedule, &a, &x.d, &x.p, x.rate, Some(&proof), Some(&expected))?;
            assert_eq!(opened, x.id());
            reached.set(true);
            Err(Fail::field(codes::LIMIT, 0))
        })
    });
    assert!(aborted.is_err() && reached.get());
    assert!(s.get(&admission::origin(&x.d)).unwrap().is_none());
    assert_eq!(x.locked(&s), 0);
    assert_eq!(lane::index::due(&s, &x.d.network, x.p.close_slot).unwrap(), None);
    assert_eq!(book(&mut s, &x, &schedule, &a, &proof, Some(&expected)).unwrap(), x.id());
}

#[test]
fn exact_overlapping_prior_limit_is_admitted_but_an_extra_unit_keeps_the_lane_empty() {
    for extra in [0, 1] {
        let (schedule, base) = clock();
        let (mut s, x, a) = inputs(&schedule, base);
        let q = calendar::limits::fixture(&x.params, &a, &x.p).unwrap();
        let expected = q.commitment(&x.params, &a).unwrap();
        let cut = q.earlier.unwrap();
        let head = prior(&x, cut - 1);
        let last = service::Prior { id: [204; 32], seal: [205; 32], first: x.p.cutoff - 1, amount: 1 + extra, ..head };
        init(&mut s, &x, &schedule, Some(&[last, head])).unwrap();
        let result = book(&mut s, &x, &schedule, &a, &q, Some(&expected));
        if extra == 0 {
            assert_eq!(result.unwrap(), x.id());
            assert_eq!(x.locked(&s), x.p.required().unwrap());
        } else {
            assert!(result.is_err());
            assert_eq!(x.locked(&s), 0);
            assert!(s.get(&admission::origin(&x.d)).unwrap().is_none());
            assert_eq!(lane::index::due(&s, &x.d.network, x.p.close_slot).unwrap(), None);
        }
        assert_eq!(x.total(&s), 2 * FUNDS);
    }
}

#[test]
fn prior_cancellation_does_not_return_its_reserved_capacity() {
    let (sched, base) = clock();
    let (mut s, x, a) = inputs(&sched, base);
    let q = calendar::limits::fixture(&x.params, &a, &x.p).unwrap();
    let expected = q.commitment(&x.params, &a).unwrap();
    let head = prior(&x, q.earlier.unwrap() + 1);
    init(&mut s, &x, &sched, Some(&[head])).unwrap();
    service::cancelled(&mut s, &x.d.network, base, &head.id).unwrap();
    assert!(service::cancelled(&mut s, &x.d.network, base, &head.id).is_err());
    assert!(book(&mut s, &x, &sched, &a, &q, Some(&expected)).is_err());
    assert_eq!(x.locked(&s), 0);
}

#[test]
fn cancelled_and_missed_pages_keep_their_holds_through_dispatch() {
    for cancelled in [true, false] {
        let (sched, base) = clock();
        let (mut s, x, a) = inputs(&sched, base);
        let (q, _) = open(&mut s, &x, &sched, &a);
        let first = x.p.close_slot;
        let old = x.locked(&s);
        let budget = a.reservation.capacity.guaranteed_ru;
        if cancelled {
            service::cancelled(&mut s, &x.d.network, base, &x.id()).unwrap();
        }
        let parent = s.fork();
        let slot = first + if cancelled { 0 } else { 2 };
        let run = quiet(&x);
        let at = observe(&mut s, &x, slot, base + 1, &parent, (&sched, base, &run, 0, Some(0)), None).unwrap();
        assert_eq!((at.vote, at.held, at.earlier), (x.id(), budget, q.earlier.unwrap()));
        assert_eq!(at.cancelled, if cancelled { base } else { 0 });
        assert_eq!(at.missed, if cancelled { 0 } else { first });
        assert!(at.progress.is_none() && !at.dispatch_held);
        let mark = s.roots();
        assert!(observe(&mut s, &x, slot, base + 1, &parent, (&sched, base, &run, 0, Some(0)), None,).is_err());
        assert_eq!(mark, s.roots());
        let next = s.fork();
        let dispatch =
            observe(&mut s, &x, x.p.cutoff - 1, base + 2, &next, (&sched, slot, &run, 0, Some(0)), None).unwrap();
        assert!(dispatch.dispatch_held && dispatch.progress.is_none());
        assert_eq!((dispatch.held, dispatch.cancelled), (budget, at.cancelled));
        assert_eq!(dispatch.missed, if cancelled { first + 1 } else { first });
        assert_eq!(x.locked(&s), old);
        assert_eq!(x.total(&s), 2 * FUNDS);
    }
}

#[test]
fn fails_on_a_missing_row_wrong_calendar_binding_or_overlay_replacement() {
    let (sched, base) = clock();
    let (mut s, x, a) = inputs(&sched, base);
    open(&mut s, &x, &sched, &a);
    let q = quiet(&x);
    for mode in 0..7 {
        let mut torn = s.fork();
        let mut second = subkey(&x.d.network, 14);
        second.push(1);
        let mut ordinal = subkey(&x.d.network, 7);
        ordinal.extend(0u64.to_be_bytes());
        let key = match mode {
            0 => subkey(&x.d.network, 13),
            1 | 2 => second,
            3 => subkey(&x.id(), 9),
            4 => ordinal,
            5 => subkey(&x.id(), 4),
            _ => subkey(&x.d.network, 6),
        };
        if mode == 1 {
            torn.delete(&key).unwrap();
        } else {
            let mut bytes = torn.get(&key).unwrap().unwrap();
            // Retain the state family and the typed record header.
            *bytes.last_mut().unwrap() ^= 1;
            torn.set(&key, bytes).unwrap();
        }
        let before = torn.fork();
        let mark = torn.roots();
        assert!(observe(&mut torn, &x, base + 1, base + 1, &before, (&sched, base, &q, 0, Some(0)), None,).is_err());
        assert_eq!(mark, torn.roots());
    }
    // Both parent and overlay have internally consistent books. A prefix
    // cannot present a cancellation absent from the accepted parent.
    let before = s.fork();
    service::cancelled(&mut s, &x.d.network, base, &x.id()).unwrap();
    let mark = s.roots();
    assert!(observe(&mut s, &x, base + 1, base + 1, &before, (&sched, base, &q, 0, Some(0)), None,).is_err());
    assert_eq!(s.roots(), mark);
}

#[test]
fn clock_receipts_and_component_caps_are_independent_preconditions() {
    let (sched, base) = clock();
    let (mut s, x, a) = inputs(&sched, base);
    let (q, _) = open(&mut s, &x, &sched, &a);
    service::cancelled(&mut s, &x.d.network, base, &x.id()).unwrap();
    let first = x.p.close_slot;
    let mark = s.roots();
    let before = s.fork();
    for mode in 0..10 {
        let mut run = quiet(&x);
        let mut spent = Some(0);
        let mut body = 0;
        let mut height = base + 1;
        let mut parent_slot = base;
        let mut slot = first;
        match mode {
            0 => spent = None,
            1 => spent = Some(q.earlier.unwrap() + 1),
            2 => body = q.body.unwrap() + 1,
            3 => run.off_roster = 1,
            4 => run.merge = 0,
            5 => run.votes = 1,
            6 => run.grants = 1,
            7 => height += 1,
            8 => parent_slot += 1,
            _ => slot = x.p.cutoff,
        }
        assert!(observe(&mut s, &x, slot, height, &before, (&sched, parent_slot, &run, body, spent), None,).is_err());
        assert_eq!(mark, s.roots());
    }
    let exact =
        observe(&mut s, &x, first, base + 1, &before, (&sched, base, &quiet(&x), q.body.unwrap(), q.earlier), None)
            .unwrap();
    assert_eq!(exact.earlier, q.earlier.unwrap());
    assert_eq!(exact.cancelled, base);
    assert_eq!(exact.held, a.reservation.capacity.guaranteed_ru);
    assert_eq!(x.locked(&s), x.p.required().unwrap());
}

#[test]
fn a_real_funded_count_needs_the_crossing_prefix_and_the_independent_bound() {
    let (schedule, base) = clock();
    let time = |offset: u64| schedule.slot_start_ms(base + offset).unwrap();
    let (mut s, x, a) = inputs(&schedule, base);
    let terms = &a.reservation;
    let height = |offset: u64| base + offset;
    let block = |offset| Block { height: height(offset), time_ms: time(offset) };
    let mut leaves = Vec::new();
    for id in [OWNER, PAYER] {
        let address = [id[0]; 20];
        let key = keys::principal(&id);
        let mut p: Principal = typed::get(&s, &key).unwrap();
        p.wallets = 1;
        p.created_height = 1;
        typed::put(&mut s, &key, &p).unwrap();
        typed::put(&mut s, &keys::bound_at(&id, 0), &BoundAt { address }).unwrap();
        leaves.push(TdhLeaf { wallet: address, cid: OWNER, wallet_tdh: 15, wallet_count: 2, identity_tdh: 20 });
    }
    let day_id = u32::try_from(time(6) / DAY_MS).unwrap() - 1;
    let mut lists = HeldLists::new();
    lists.insert(day_id, leaves, vec![]).unwrap();
    let lists = Arc::new(lists);
    let day = lists.roots(day_id).unwrap();
    typed::put(&mut s, &keys::tdh_day(day.day), &day.tdh_day()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day.day }).unwrap();

    let (plan, expected) = open(&mut s, &x, &schedule, &a);
    let work = quiet(&x);
    let idle = |s: &mut State, i: u64| {
        let p = s.fork();
        let receipt =
            observe(s, &x, base + i, height(i), &p, (&schedule, base + i - 1, &work, 0, Some(0)), None).unwrap();
        assert_eq!(receipt.held, 0);
        assert!(receipt.progress.is_none() && !receipt.dispatch_held);
    };
    idle(&mut s, 1);
    let id = x.id();
    let reserved = x.locked(&s);
    assert_eq!(reserved, x.p.required().unwrap());
    let body = Value::Struct(vec![Value::b32(&id), Value::Uint(2)]);
    x.execute(&mut s, OWNER, block(1), true, 1_000_000, |s, cx| {
        let voter = Voter {
            position: Position {
                branch: [81; 32],
                height: cx.block.height,
                at: cx.block.time_ms,
                tx: *cx.tx_id,
                principal: OWNER,
            },
            vote: id,
            policy: x.d.policy,
            group: terms.group,
            version: terms.group_version,
            role_excluded: false,
        };
        admission::submit(s, cx, &voter, &x.d, (&x.p, x.rate), terms, &body)
    })
    .unwrap();
    for i in 2..=6 {
        idle(&mut s, i);
    }
    let closed = s.fork();
    let parent = point(&schedule, base + 6, height(6), [61; 32], &closed);
    idle(&mut s, 7);
    // The next block installs a later TDH day. Only the selected parent
    // supplies group membership, accepted casts, and their close weights.
    let mut later = HeldLists::new();
    later.insert(day_id + 1, vec![], vec![]).unwrap();
    let advanced = later.roots(day_id + 1).unwrap();
    typed::put(&mut s, &keys::tdh_day(advanced.day), &advanced.tdh_day()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: advanced.day }).unwrap();
    let crossing = point(&schedule, base + 7, height(7), parent.0.block_root(), &s);
    assert_ne!(s.roots(), closed.roots());
    let snapshot = {
        let empty = State::new();
        let mut roles = State::new();
        let evidence = |roles| Evidence {
            tip: crossing.0.block_root(),
            schedule: &schedule,
            parent: Point { header: &parent.0, fields: &parent.1 },
            crossing: Point { header: &crossing.0, fields: &crossing.1 },
            parent_state: &closed,
            before_transactions: None,
            lists: &lists,
            conflicts: roles,
        };
        let issue = |roles| {
            ordered::fixture(
                &x.d,
                &evidence(roles),
                &s,
                Placement::Parent,
                terms.policy,
                (terms.group, terms.group_version),
                day,
            )
            .unwrap()
        };
        let context = issue(&empty).0.role_context;
        for who in [OWNER, PAYER] {
            let mut value = tag(PENDING).to_vec();
            value.push(0);
            roles.set(&conflict_key(&context, &who), value).unwrap();
        }
        let (cert, anchor) = issue(&roles);
        let mut slot = None;
        ordered::pin(&mut slot, &x.d, &anchor, &cert, evidence(&roles), &s, &Meter::unlimited()).unwrap();
        slot.unwrap()
    };
    let cut = snapshot.cut();
    let start = checkpoint(&s, &x.d, &cut).unwrap();
    let before = s.fork();
    let run = |s: &mut State, pin: Option<&B32>, system: &SystemRun| {
        let page = service::Page {
            snapshot: &snapshot,
            approved: &a,
            domain: &x.d,
            plan: &x.p,
            rate: x.rate,
            proof: Some(&plan),
            expected: pin,
        };
        observe(s, &x, base + 8, height(8), &before, (&schedule, base + 7, system, 0, Some(0)), Some(&page))
    };
    for wrong in [None, Some(&[129; 32])] {
        assert!(run(&mut s, wrong, &work).is_err());
        assert_eq!(s.roots(), before.roots());
        assert_eq!(checkpoint(&s, &x.d, &cut).unwrap(), start);
    }
    let mut wrong_component = work.clone();
    wrong_component.scan = 1;
    assert!(run(&mut s, Some(&expected), &wrong_component).is_err());
    assert_eq!(s.roots(), before.roots());
    let receipt = run(&mut s, Some(&expected), &work).unwrap();
    assert_eq!(receipt.vote, x.id());
    assert_eq!(receipt.earlier, plan.earlier.unwrap());
    assert_eq!(receipt.held, terms.capacity.guaranteed_ru);
    assert_eq!((receipt.missed, receipt.cancelled), (0, 0));
    let next = receipt.progress.unwrap();
    assert_eq!((next.expected.index, next.observed, next.finished), (1, 1, false));
    assert!(x.locked(&s) < reserved);
    let mark = s.roots();
    assert!(run(&mut s, Some(&expected), &work).is_err());
    assert_eq!(s.roots(), mark);
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn a_prior_debit_only_in_the_proof_gap_still_needs_the_whole_envelope() {
    let (sched, base) = clock();
    let (mut s, x, a) = inputs(&sched, base);
    let q = calendar::limits::fixture(&x.params, &a, &x.p).unwrap();
    let expected = q.commitment(&x.params, &a).unwrap();
    let predecessor = service::Prior { first: base + 18, until: base + 19, ..prior(&x, q.earlier.unwrap() + 1) };
    init(&mut s, &x, &sched, Some(&[predecessor])).unwrap();
    assert!(book(&mut s, &x, &sched, &a, &q, Some(&expected)).is_err());
    assert_eq!(x.locked(&s), 0);
    assert_eq!(lane::index::due(&s, &x.d.network, base + 19).unwrap(), None);
}
