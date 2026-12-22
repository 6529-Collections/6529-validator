use super::super::super::super::membership::snapshot::tests::clock;
use super::*;
use crate::params::EpochClock;
use admission::issuance::{self, Import, Inventory};
use chain_tx::schedule::schedule_root;
#[test]
fn a_locally_funded_ten_member_fixture_cannot_guarantee_the_full_creation_ceiling() {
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
    let height = |offset: u64| base + offset;
    let block = |offset| Block { height: height(offset), time_ms: time(offset) };

    let cap = a.reservation.capacity;
    let i = Inventory {
        route: issuance::Route::CountOnly,
        manifest: [72; 32],
        extra_per_tx: 0,
        outside_txs: 0,
        imports: Import::Inactive,
        first_slot: base,
        exclusive_end: cap.until,
    };
    let plan = calendar::limits::fixture(&x.params, &a, &x.p).unwrap();
    let expected = plan.commitment(&x.params, &a).unwrap();
    let pin = i.commitment(&a, x.d.network, cap.profile, 2);
    let before = s.roots();
    x.execute(&mut s, OWNER, block(0), false, 1_000_000, |s, cx| {
        assert_eq!(counter_end(s)?, 3);
        let opening =
            admission::OpeningInputs { approved: &a, domain: &x.d, plan: &x.p, rate: x.rate, schedule: &schedule };
        assert!(issuance::verify(s, cx, opening, None, Some(&pin)).is_err());
        assert!(issuance::verify(s, cx, opening, Some(&i), None).is_err());
        let narrower = Inventory { route: issuance::Route::Full, ..i };
        assert_ne!(pin, narrower.commitment(&a, x.d.network, cap.profile, 2));
        assert!(issuance::verify(s, cx, opening, Some(&narrower), Some(&pin)).is_err());
        let stale = i.commitment(&a, x.d.network, cap.profile, 1);
        assert!(issuance::verify(s, cx, opening, Some(&i), Some(&stale)).is_err());
        let result = issuance::reserve(s, cx, opening, Some(&i), Some(&pin), Some(&plan), Some(&expected));
        assert!(matches!(result,Err(Fail::Rule(e)) if e.code==codes::LIMIT));
        Ok(())
    })
    .unwrap();
    assert_eq!(s.roots(), before);
    assert_eq!(x.locked(&s), 0);
}
