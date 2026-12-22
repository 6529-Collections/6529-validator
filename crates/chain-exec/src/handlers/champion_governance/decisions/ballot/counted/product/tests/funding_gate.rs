// The fixture supplies the private authority's recognized policy and session.
// All funding, custody, serial count and group checks use the actual adapter.
use super::super::super::membership::ClosePolicy;
use super::super::admission::{self, Approved, Capacity, Position, Reservation, Voter};
use super::*;
use crate::typed::{Group, GroupDef};
use chain_tx::wave_ops::{group, origin, Member};

fn setup() -> (State, Example, Approved) {
    setup_on(example())
}
fn setup_on(input: (State, Example)) -> (State, Example, Approved) {
    let (mut s, mut x) = input;
    let policy = ClosePolicy { terms: [80; 32], exclude_shared: false, exclude_champions: false };
    x.d.policy = policy.commitment();
    // Two originals, seven possible issuances and one crossing prefix.
    x.p.bound = 10;
    x.p.allocation = lane::allocation(&x.d.network, &x.p, x.base + 1).unwrap();
    x.d.plan = x.p.commitment();
    let width = u64::from(x.params.slot_ms);
    let group = [87; 32];
    let g = Group { version: 1, controller: OWNER, visibility: 1, active_from: 10, origin: origin::NATIVE };
    let def = GroupDef {
        predicate_mode: group::ALL_CLAUSES,
        excludes: vec![Member { kind: group::PRINCIPAL, value: PAYER }],
        ..Default::default()
    };
    typed::put(&mut s, &keys::group(&group), &g).unwrap();
    typed::put(&mut s, &keys::group_def(&group, 1), &def).unwrap();
    let reservation = Reservation {
        capacity: Capacity {
            profile: [82; 32],
            rules: 19,
            until: x.p.cutoff,
            per_slot: 1,
            crossing_extra: 1,
            crossing_slack: 0,
            other_system_ru: x.params.rules.system_work_ru() - 720_000,
            guaranteed_ru: 720_000,
            opening_ru: 400_000,
            opening_limit: x.p.required().unwrap(),
        },
        policy,
        group,
        group_version: 1,
        before_transactions: false,
        session: [88; 32],
        starts: x.p.session_start * width,
        ends: (x.base + 22) * width,
        deadline: x.p.cutoff * width,
    };
    let approval = Approved {
        position: Position { branch: [89; 32], height: x.base, at: x.d.binding.opens, tx: [42; 32], principal: OWNER },
        receipt: reservation.commitment(&x.d, &x.p, x.rate).unwrap(),
        reservation,
    };
    (s, x, approval)
}
fn enroll(s: &mut State, x: &Example, a: &Approved) -> Result<B32, Fail> {
    x.run(s, OWNER, 0, true, |s, cx| admission::enroll(s, cx, a, &x.d, &x.p, x.rate))
}

#[test]
fn full_growth_and_post_commit_delay_reserve_the_last_feasible_opportunity() {
    let (mut s, x, a) = setup();
    let first = x.p.close_slot;
    assert_eq!(a.reservation.capacity.issuance(2, x.base, first), Some(10));
    assert_eq!(x.d.binding.closes, (first - 1) * u64::from(x.params.slot_ms));
    assert_eq!(enroll(&mut s, &x, &a).unwrap(), x.id());
    assert_eq!(x.locked(&s), x.p.required().unwrap());
    assert_eq!(x.total(&s), 2 * FUNDS);
    let at = |n| lane::index::due(&s, &x.d.network, n).unwrap();
    assert_eq!(at(first - 1), None);
    assert_eq!(at(first).unwrap().kind, lane::index::Kind::Page(0));
    assert_eq!(at(first + 9).unwrap().kind, lane::index::Kind::Page(9));
    assert_eq!(at(first + 10), None);
    let dispatch = at(x.p.cutoff - 1).unwrap();
    assert_eq!(dispatch.kind, lane::index::Kind::Dispatch);
    assert_eq!((dispatch.id, dispatch.allocation), (x.id(), x.p.allocation));
    assert_eq!(at(x.p.cutoff), None);
}

#[test]
fn funding_is_insufficient_without_time_capacity_and_a_complete_growth_bound() {
    for mode in 0..9 {
        let (mut s, x, mut a) = setup();
        let c = &mut a.reservation.capacity;
        match mode {
            0 => c.per_slot = 2,
            1 => c.crossing_extra = 2,
            2 => c.crossing_slack = 1,
            3 => c.other_system_ru += 1,
            4 => c.opening_limit -= 1,
            5 => c.until -= 1,
            6 => c.rules = 20,
            7 => c.guaranteed_ru -= 1,
            _ => c.per_slot = u64::MAX,
        }
        // Even a fresh approval cannot make inadequate resources sufficient.
        a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
        assert!(enroll(&mut s, &x, &a).is_err());
        assert_eq!(x.locked(&s), 0);
        assert_eq!(lane::index::due(&s, &x.d.network, x.p.close_slot).unwrap(), None);
        assert!(s.get(&admission::origin(&x.d)).unwrap().is_none());
        assert_eq!(x.total(&s), 2 * FUNDS);
    }
}

#[test]
fn old_approval_never_covers_another_session_placement_or_receipt() {
    for mode in 0..7 {
        let (mut s, x, mut a) = setup();
        match mode {
            0 => a.reservation.session[0] ^= 1,
            1 => a.position.height += 1,
            2 => a.position.tx[0] ^= 1,
            3 => a.position.principal = PAYER,
            4 => a.reservation.before_transactions = true,
            5 => a.reservation.group_version += 1,
            _ => a.receipt = ZERO32,
        }
        assert!(enroll(&mut s, &x, &a).is_err());
        assert_eq!(x.locked(&s), 0);
        assert!(s.get(&admission::origin(&x.d)).unwrap().is_none());
    }
}

#[test]
fn the_same_approved_source_cannot_open_a_new_digest() {
    let (mut s, mut x, mut a) = setup();
    let original = enroll(&mut s, &x, &a).unwrap();
    let vault = x.vault();
    let locked = x.locked(&s);
    let key = admission::origin(&x.d);
    // A new subject, timetable and allocation still have the same source.
    let width = u64::from(x.params.slot_ms);
    x.d.action[0] ^= 1;
    x.p.close_slot = x.base + 24;
    x.p.bound = 26;
    x.p.cutoff = x.base + 60;
    x.p.allocation = lane::allocation(&x.d.network, &x.p, x.base + 20).unwrap();
    x.d.binding.closes = (x.p.close_slot - 1) * width;
    x.d.binding.expires = (x.p.cutoff + 1) * width;
    x.d.plan = x.p.commitment();
    a.reservation.capacity.opening_limit = x.p.required().unwrap();
    a.reservation.capacity.until = x.p.cutoff;
    a.reservation.deadline = x.p.cutoff * width;
    a.reservation.ends = (x.p.cutoff + 1) * width;
    a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
    assert_ne!(original, x.id());
    assert_eq!(admission::origin(&x.d), key);
    let error = enroll(&mut s, &x, &a).unwrap_err();
    assert!(matches!(error,Fail::Rule(e) if e.code==codes::ALREADY_EXISTS));
    assert_eq!(x.locked(&s), 0);
    assert_eq!(money::balance(&s, HolderKind::System, &vault, &x.p.asset).unwrap(), locked);
    assert!(binding(&s, &x.id()).unwrap().is_none());
}

#[test]
fn current_role_and_group_precede_the_first_distinct_cast() {
    let (mut s, x, a) = setup();
    let id = enroll(&mut s, &x, &a).unwrap();
    let submit = |state: &mut State, who: B32, choice: u64, excluded: bool, offset: u64| {
        let body = Value::Struct(vec![Value::b32(&id), Value::Uint(choice.into())]);
        x.run(state, who, offset, true, |s, cx| {
            let voter = Voter {
                position: Position {
                    branch: [81; 32],
                    height: cx.block.height,
                    at: cx.block.time_ms,
                    tx: *cx.tx_id,
                    principal: who,
                },
                vote: id,
                policy: x.d.policy,
                group: a.reservation.group,
                version: 1,
                role_excluded: excluded,
            };
            admission::submit(s, cx, &voter, &x.d, (&x.p, x.rate), &a.reservation, &body)
        })
    };
    assert!(submit(&mut s, PAYER, 2, false, 1).is_err());
    assert!(submit(&mut s, OWNER, 2, true, 1).is_err());
    assert_eq!(Ledger::on(&s, &x.d, &id).unwrap().counts(), (2, 0));
    submit(&mut s, OWNER, 2, false, 1).unwrap();
    assert!(matches!(submit(&mut s,OWNER,1,false,2),
 Err(Fail::Rule(e)) if e.code==codes::ALREADY_EXISTS));
    assert!(submit(&mut s, OWNER, 2, false, 7).is_err());
    let ledger = Ledger::on(&s, &x.d, &id).unwrap();
    assert_eq!(ledger.counts(), (2, 1));
    assert_eq!(ledger.row(1).unwrap().1.unwrap().choice, 2);
    assert_eq!(x.locked(&s), x.p.required().unwrap());
    assert_eq!(x.total(&s), 2 * FUNDS);
}

// The prices are illustrative. The workload probe executes the existing
// system fixture; the ceiling comes from the joint Params of example().
use admission::calendar::{self, Allocation, Envelope, Used};

fn funded() -> (State, Example, Approved, Envelope) {
    funded_on(setup())
}
fn funded_on(input: (State, Example, Approved)) -> (State, Example, Approved, Envelope) {
    let (s, mut x, mut a) = input;
    x.rate.page = 850_000;
    x.p.per_page = 850_000 * RU;
    x.p.allocation = lane::allocation(&x.d.network, &x.p, x.base + 1).unwrap();
    x.d.plan = x.p.commitment();
    let cap = &mut a.reservation.capacity;
    cap.guaranteed_ru = 1_470_000;
    cap.other_system_ru = 530_000;
    cap.opening_limit = x.p.required().unwrap();
    let env = Envelope {
        calendar: [91; 32],
        profile: cap.profile,
        first: x.p.close_slot,
        until: x.p.cutoff,
        normal: 62_500,
        first_units: 100_000,
        body: 5_000,
        earlier: 362_500,
        hash_ru: 1_000,
        overhead_ru: 150_000,
    };
    a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
    (s, x, a, env)
}

fn reserved(s: &mut State, x: &Example, a: &Approved, service: Option<&Allocation>) -> Result<B32, Fail> {
    x.run(s, OWNER, 0, true, |s, cx| calendar::reserve(s, cx, a, &x.d, &x.p, x.rate, service))
}

#[test]
fn measured_work_and_the_complete_first_unit_allowance_fit_exactly() {
    let (mut s, x, a, bounds) = funded();
    let system = crate::system::count_work_probe();
    assert_eq!(system.queue.work, 20_000);
    assert_eq!(system.bindings, 15_500);
    assert_eq!(system.scan, 27_000);
    assert_eq!(system.used(), 62_500);
    let stock = x.params.rules.system_work_ru();
    assert_eq!(stock, 2_000_000);
    let payment = Used { system: &system, body: 5_000, earlier: 362_500 };
    assert_eq!(payment.remaining(&bounds, stock).unwrap(), 1_570_000);
    let mut peak = system.clone();
    peak.standing_seed += bounds.first_units;
    let saturated = Used { system: &peak, body: 5_000, earlier: 362_500 };
    assert_eq!(saturated.remaining(&bounds, stock).unwrap(), 1_470_000);
    let service = Allocation { bounds, accepted: bounds.seal(&a.receipt) };
    assert_eq!(reserved(&mut s, &x, &a, Some(&service)).unwrap(), x.id());
    assert_eq!(x.locked(&s), 13_890_000 * RU);
    assert_eq!(x.total(&s), 2 * FUNDS);
    assert_eq!(lane::index::due(&s, &x.d.network, x.p.close_slot).unwrap().unwrap().id, x.id());
}

#[test]
fn measurements_never_substitute_for_a_full_calendar() {
    for n in 0..10 {
        let (mut s, x, mut a, mut bounds) = funded();
        let prior = bounds.seal(&a.receipt);
        match n {
            0 => {}
            1 => bounds.first += 1,
            2 => bounds.until -= 1,
            3 => bounds.calendar = ZERO32,
            4 => bounds.profile = ZERO32,
            5 => {
                bounds.first_units += 1;
                a.reservation.capacity.other_system_ru += 1;
            }
            6 => bounds.earlier = u64::MAX,
            7 => bounds.overhead_ru = 200_000,
            8 => bounds.calendar[0] ^= 1,
            _ => bounds.body -= 1,
        }
        a.receipt = a.reservation.commitment(&x.d, &x.p, x.rate).unwrap();
        let accepted = if n == 8 { prior } else { bounds.seal(&a.receipt) };
        let service = Allocation { bounds, accepted };
        assert!(reserved(&mut s, &x, &a, (n != 0).then_some(&service)).is_err());
        assert_eq!(x.locked(&s), 0);
        assert_eq!(x.total(&s), 2 * FUNDS);
        assert_eq!(lane::index::due(&s, &x.d.network, x.p.close_slot).unwrap(), None);
    }
}

#[test]
fn an_unexpected_mandatory_unit_cannot_borrow_the_count_allowance() {
    let (_, x, _, env) = funded();
    let mut system = crate::system::count_work_probe();
    let cap = x.params.rules.system_work_ru();
    assert!(Used { system: &system, body: 5001, earlier: 0 }.remaining(&env, cap).is_err());
    assert!(Used { system: &system, body: 0, earlier: 362501 }.remaining(&env, cap).is_err());
    system.standing_seed += 100_001;
    assert!(Used { system: &system, body: 0, earlier: 0 }.remaining(&env, cap).is_err());
    system.scan = u64::MAX;
    assert!(Used { system: &system, body: 0, earlier: 0 }.remaining(&env, u64::MAX).is_err());
}

mod ordered;

mod creation_cap;
mod interval;

mod admit;
