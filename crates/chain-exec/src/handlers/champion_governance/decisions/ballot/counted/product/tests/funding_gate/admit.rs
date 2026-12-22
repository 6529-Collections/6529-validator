use super::*;

// Synthetic protected authority only. The separate complete issuance proof
// is intentionally absent here; this 10-bound fixture cannot authorize it.
#[test]
fn funded_interval_needs_an_independent_accepted_demand_seal() {
    use super::super::super::super::membership::snapshot::tests::clock;
    use super::calendar::limits::observed::interval::{self as service, demand};
    use crate::{params::EpochClock, system::SystemRun};
    use chain_tx::schedule::schedule_root;
    let (sched, activation) = clock();
    let base = activation + 2;
    let time = |at| sched.slot_start_ms(at).unwrap();
    let block = |at| Block { height: at, time_ms: time(at) };
    let mut params = Params::new(sched.rules_at(base).unwrap().clone());
    params.epochs = EpochClock::of(&sched).unwrap();
    params.activation_day = (sched.entries()[0].activation_time_ms / DAY_MS).try_into().unwrap();
    let (mut s, mut x, mut a, _) = funded_on(setup_on(example_on(params, base)));
    x.d.binding.opens = time(base);
    x.d.binding.closes = time(base + 7);
    x.d.binding.expires = time(base + 21);
    x.rate.page = 1_150_000;
    x.p.per_page = 1_150_000 * RU;
    x.p.allocation = lane::allocation(&x.d.network, &x.p, base + 1).unwrap();
    x.d.plan = x.p.commitment();
    a.position.at = time(base);
    let c = &mut a.reservation.capacity;
    c.profile = schedule_root(sched.activated(base));
    c.guaranteed_ru = 1_770_000;
    c.other_system_ru = 230_000;
    c.opening_ru = 2_000_000;
    c.opening_limit = x.p.required().unwrap();
    a.reservation.starts = time(base + 7);
    a.reservation.ends = time(base + 22);
    a.reservation.deadline = time(base + 20);
    a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
    let prior = service::Prior { id: [202; 32], seal: [203; 32], first: base, until: x.p.cutoff, amount: 90_000 };
    x.execute(&mut s, OWNER, block(base - 1), true, 1_000_000, |s, cx| {
        service::fixture(s, cx, &sched, base + 1, x.p.cutoff, Some(([201; 32], &[prior])))
    })
    .unwrap();
    let parent = s.fork();
    let work = SystemRun { merge: x.params.rules.prices().absent(), ..Default::default() };
    let spent = [service::Spent { id: prior.id, seal: prior.seal, slot: base, height: base, ru: 1_234 }];
    let input = service::PrefixAt {
        parent: &parent,
        parent_slot: base - 1,
        schedule: &sched,
        system: &work,
        items_work: 5_000,
        receipts: Some(&spent),
    };
    let done = x
        .execute(&mut s, OWNER, block(base), false, 1_770_000, |s, cx| service::consume(s, cx, Some(&input), None))
        .unwrap();
    let post = s.fork();
    x.execute(&mut s, OWNER, block(base), true, 3_000_000, |s, cx| demand::fixture(s, cx, &a, &x.d, &x.p, x.rate))
        .unwrap();
    let current = s.fork();
    let id = x
        .execute(&mut s, OWNER, block(base), true, 3_000_000, |s, cx| {
            let mut b = demand::Boundary {
                branch: a.position.branch,
                index: 1,
                parent: &parent,
                parent_slot: base - 1,
                post: &post,
                system: &work,
                items_work: 5_000,
                receipts: Some(&spent),
                observed: &done,
            };
            let pin = demand::fixture_seal(&current, cx, &a, &x.d, &x.p, x.rate, &sched, &b)?;
            // The independent funding seal cannot replace an ordered execution.
            executor::assert_no_selection(
                &current,
                cx,
                admission::OpeningInputs { approved: &a, domain: &x.d, plan: &x.p, rate: x.rate, schedule: &sched },
                &b,
                &pin,
            );
            let get = |v: &demand::Boundary<'_>, expected: Option<&B32>| {
                demand::Accepted::open(&current, cx, &a, &x.d, &x.p, x.rate, &sched, v, expected)
            };
            assert!(get(&b, None).is_err());
            assert!(get(&b, Some(&[9; 32])).is_err());
            b.branch[0] ^= 1;
            assert!(get(&b, Some(&pin)).is_err());
            b.branch[0] ^= 1;
            b.parent_slot += 1;
            assert!(get(&b, Some(&pin)).is_err());
            b.parent_slot -= 1;
            b.receipts = None;
            assert!(get(&b, Some(&pin)).is_err());
            b.receipts = Some(&spent);
            b.index += 1;
            assert!(get(&b, Some(&pin)).is_err());
            b.index -= 1;
            b.items_work += 1;
            assert!(get(&b, Some(&pin)).is_err());
            b.items_work -= 1;
            let work = get(&b, Some(&pin))?;
            assert!(work.verify_at(&post).is_err());
            work.verify_at(&current)?;
            work.reserve(s, cx, &a, &x.d, &x.p, x.rate, &sched)
        })
        .unwrap();
    assert_eq!(id, x.id());
    assert_eq!(x.locked(&s), x.p.required().unwrap());
    assert_eq!(x.total(&s), 2 * FUNDS);
}
