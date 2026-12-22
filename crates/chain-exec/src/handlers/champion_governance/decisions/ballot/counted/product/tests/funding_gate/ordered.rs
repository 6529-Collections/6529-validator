//! End-to-end private flow on the scheduled clock. The branch and duty
//! evidence here are deliberately synthetic. No transaction dispatcher,
//! signature issuance, or payment effect is installed by this test.
use super::super::super::super::membership::{
    conflict_key,
    snapshot::{
        ordered,
        tests::{clock, point},
        Evidence, Placement, Point,
    },
};
use super::super::super::session;
use super::*;
use crate::{
    params::EpochClock,
    tdh::TdhLeaf,
    typed::{BoundAt, Meta},
};
use chain_tx::schedule::schedule_root;
use std::sync::Arc;

#[test]
fn a_funded_close_pins_one_electorate_through_system_work_payer_and_session() {
    let (schedule, base) = clock();
    let time = |offset: u64| schedule.slot_start_ms(base + offset).unwrap();
    let mut params = Params::new(schedule.rules_at(base).unwrap().clone());
    params.epochs = EpochClock::of(&schedule).unwrap();
    params.activation_day = u32::try_from(schedule.entries()[0].activation_time_ms / DAY_MS).unwrap();
    let (mut s, mut x, mut a, _) = funded_on(setup_on(example_on(params, base)));
    x.d.binding.opens = time(0);
    x.d.binding.closes = time(7);
    x.d.binding.expires = time(21);
    a.position.at = time(0);
    a.reservation.capacity.profile = schedule_root(schedule.activated(base));
    a.reservation.starts = time(7);
    a.reservation.ends = time(22);
    a.reservation.deadline = time(20);
    a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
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

    let plan = calendar::limits::fixture(&x.params, &a, &x.p).unwrap();
    let expected = plan.commitment(&x.params, &a).unwrap();
    let allocation = x
        .execute(&mut s, OWNER, block(0), true, 1_000_000, |s, cx| {
            let grant = calendar::limits::issue(cx, &a, &x.d, &x.p, x.rate, Some(&plan), Some(&expected))?;
            let id = calendar::reserve(s, cx, &a, &x.d, &x.p, x.rate, Some(&grant))?;
            assert_eq!(id, x.id());
            Ok(grant)
        })
        .unwrap();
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
    let closed = s.fork();
    let parent = point(&schedule, base + 6, height(6), [61; 32], &closed);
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
    let service = |s: &mut State, offset: u64| {
        // Measure the native absent merge frontier on this prefix. Remaining
        // inactive stages are modeled, not a successful production frame.
        let rules = &x.params.rules;
        let mut prefix = s.fork();
        assert!(prefix.get(&keys::merge_due_queue()).unwrap().is_none());
        let mut notes = Vec::new();
        let budget = rules.system_work_ru();
        let charged = crate::merges::queue::step(
            &mut prefix,
            rules,
            budget,
            budget / 2,
            time(offset),
            height(offset),
            x.params.handle_cooldown_ms,
            &mut notes,
            &x.p.asset,
        )
        .unwrap();
        assert!(notes.is_empty());
        assert_eq!(s.roots(), prefix.roots());
        assert!(charged > 0);
        assert_eq!(charged, rules.prices().absent());
        let work = crate::system::SystemRun { merge: charged, ..Default::default() };
        let used = Used { system: &work, body: 0, earlier: allocation.bounds.earlier };
        x.execute(s, OWNER, block(offset), false, terms.capacity.guaranteed_ru, |s, cx| {
            use calendar::limits::observed::{available, Prefix};
            let env = crate::params::Env {
                block: block(offset),
                params: cx.params,
                tdh: cx.tdh,
                entry_ordinal: cx.entry_ordinal,
            };
            let report = Prefix {
                state: &*s,
                env: &env,
                slot: height(offset),
                profile: terms.capacity.profile,
                system: &work,
                system_items_work: used.body,
                earlier_actual: Some(0),
            };
            let read = |input| available(input, cx, &a, &x.d, &x.p, x.rate, Some(&plan), Some(&expected));
            assert!(read(None).is_err());
            let wrong = Prefix { slot: height(offset) + 1, ..report };
            assert!(read(Some(&wrong)).is_err());
            let room = read(Some(&report))?;
            assert_eq!((room.slot, room.page, room.vote), (height(offset), offset - 8, id));
            assert_eq!(room.allocation, x.p.allocation);
            assert_eq!(room.seal, allocation.accepted);
            assert_eq!(room.authorized_ru, terms.capacity.guaranteed_ru);
            assert_eq!(room.balance.system, charged);
            assert_eq!(room.balance.earlier_held, allocation.bounds.earlier);
            assert_eq!(room.balance.remaining, budget - charged - used.body - allocation.bounds.earlier);
            let capacity = calendar::limits::remaining(cx, &a, Some(&plan), Some(&expected), &used)?;
            assert_eq!(capacity, room.balance.remaining);
            let before = cx.meter.ru_used();
            let progress = calendar::run(
                s,
                cx,
                admission::CountInputs {
                    domain: &x.d,
                    snapshot: &snapshot,
                    plan: &x.p,
                    rate: x.rate,
                    reservation: terms,
                },
                &allocation.bounds,
                &used,
            )?;
            Ok((progress, cx.meter.ru_used() - before))
        })
    };
    // The mandatory phase runs first, then an ordinary transaction can
    // only pay for the next page. The payer is excluded from this ballot.
    let prior_pool = x.pool(&s);
    let owner = x.balance(&s, OWNER);
    let (next, work) = service(&mut s, 8).unwrap();
    assert_eq!((next.expected.index, next.observed, next.finished), (1, 1, false));
    let debit = x.pool(&s) - prior_pool;
    assert!(debit > 0 && debit <= x.p.per_page + x.p.per_pair);
    assert_eq!(debit, u128::from(work) * x.rate.per_ru);
    assert_eq!(x.locked(&s), reserved - debit);
    let pay = |s: &mut State, wanted| {
        x.execute(s, PAYER, block(8), true, 1_600_000, |s, cx| {
            admission::advance(s, cx, &snapshot, x.p, x.rate, terms, wanted)
        })
    };
    let payer = x.balance(&s, PAYER);
    assert!(matches!(pay(&mut s,start.expected),Err(Fail::Rule(e)) if e.code==codes::STALE_VERSION));
    assert_eq!(checkpoint(&s, &x.d, &cut).unwrap(), next);
    assert!(x.balance(&s, PAYER) < payer);
    assert_eq!(x.locked(&s), reserved - debit);
    let before = x.balance(&s, PAYER);
    let done = pay(&mut s, next.expected).unwrap();
    assert_eq!((done.expected.index, done.observed, done.finished), (2, 1, true));
    assert!(x.balance(&s, PAYER) < before);
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.balance(&s, OWNER), owner + reserved - debit);
    assert_eq!(x.total(&s), 2 * FUNDS);
    let final_roots = s.roots();
    let (retained, probe) = service(&mut s, 9).unwrap();
    assert_eq!(retained, done);
    assert!(probe > 0);
    assert_eq!(s.roots(), final_roots);

    let mut check = |offset| {
        x.execute(&mut s, OWNER, block(offset), false, 1_000_000, |s, cx| {
            let view = snapshot.view(cx.meter)?;
            let facts = session::cases::facts(
                s,
                cx,
                &x.d,
                &x.p,
                view.ledger(),
                cut,
                (terms.session, terms.starts, terms.ends, terms.deadline),
            )?;
            let count = admission::CountInputs {
                domain: &x.d,
                snapshot: &snapshot,
                plan: &x.p,
                rate: x.rate,
                reservation: terms,
            };
            let expected = admission::payment(s, cx, count, &facts)?;
            let actual = session::terminal::fixture(s, cx, &snapshot, &x.d, &x.p, x.rate, terms)?;
            assert_eq!(expected.key.vote, actual.key.vote);
            assert_eq!(expected.source, actual.source);
            assert_eq!(expected.winner, actual.winner);
            assert_eq!(expected.session, actual.session);
            assert_eq!(expected.payment, actual.payment);
            assert_eq!(expected.until, actual.until);
            assert_eq!(expected.reserve, actual.reserve);
            Ok(expected)
        })
    };
    let checked = check(19).unwrap();
    assert_eq!(checked.winner, x.d.ranked[1]);
    assert_eq!(checked.session, terms.session);
    assert_eq!(checked.payment.amount, 7);
    assert!(check(20).is_err());
    assert_eq!(s.roots(), final_roots);
}
