//! Ordinary enrollment against the actual state and fee adapter. The
//! fixture supplies a synthetic permission. No committee authority is issued.
use super::super::super::membership::ClosePolicy;
use super::super::admission::{self, Approved, Capacity, Position, Reservation};
use super::super::ordinary::price;
use super::*;
use chain_tx::rules::SECTION_TXS;

const EXTRA: u128 = 100_000_000_000_000_000_000_000;

fn configured(b2: u128) -> (State, Example, Approved) {
    let (mut s, mut x) = example();
    let rules = &x.params.rules;
    let per_slot = 2 * u64::from(rules.section_cap(SECTION_TXS).max_items);
    let close = x.base + 7;
    let issued = counter_end(&s).unwrap() - 1;
    let bound = issued + (close - x.base) * per_slot;
    let (p, rate) = price::tests::quote(rules, OWNER, bound, close, x.base + 20, b2);
    x.rate = rate;
    x.p = p;
    x.d.plan = p.commitment();
    let policy = ClosePolicy { terms: [80; 32], exclude_shared: true, exclude_champions: true };
    x.d.policy = policy.commitment();
    let deadline = p.cutoff * u64::from(x.params.slot_ms);
    let reservation = Reservation {
        capacity: Capacity {
            profile: [82; 32],
            rules: rules.version,
            until: p.cutoff,
            per_slot,
            crossing_extra: 0,
            crossing_slack: 0,
            other_system_ru: 0,
            guaranteed_ru: 0,
            opening_ru: price::tests::enrollment(rules),
            opening_limit: price::terms(&p).unwrap(),
        },
        policy,
        group: [87; 32],
        group_version: 1,
        before_transactions: true,
        session: [88; 32],
        starts: x.d.binding.closes,
        ends: deadline,
        deadline,
    };
    let a = Approved {
        position: Position { branch: [89; 32], height: x.base, at: x.d.binding.opens, tx: [42; 32], principal: OWNER },
        receipt: reservation.commitment(&x.d, &p, rate).unwrap(),
        reservation,
    };
    money::credit(&mut s, HolderKind::Principal, &OWNER, &p.asset, EXTRA).unwrap();
    (s, x, a)
}

fn attempt(s: &mut State, x: &Example, a: &Approved) -> Result<(), Fail> {
    x.run(s, OWNER, 0, true, |s, cx| ordinary::register(s, cx, &x.d, &x.p, x.rate, a, 0))
}

fn no_opening(s: &State, x: &Example) {
    let id = x.id();
    for key in [admission::origin(&x.d), pending(&id), subkey(&id, 1), subkey(&id, 2), subkey(&id, 23), subkey(&id, 24)]
    {
        assert!(s.get(&key).unwrap().is_none());
    }
    assert!(binding(s, &id).unwrap().is_none());
    assert_eq!(x.locked(s), 0);
    assert_eq!(x.total(s), EXTRA + 2 * FUNDS);
}

#[test]
fn pre_open_price_move_refuses_old_terms_atomically_and_keeps_ordinary_fees() {
    for original in [RU - 1, RU + 1] {
        let (mut s, x, a) = configured(original);
        let principal = x.balance(&s, OWNER);
        let pool = x.pool(&s);
        assert!(matches!(attempt(&mut s, &x, &a), Err(Fail::Rule(e))
            if e.code == codes::FIELD_RULE || e.code == codes::FEE_UNCOVERED));
        no_opening(&s, &x);
        let paid = principal - x.balance(&s, OWNER);
        assert!(paid > 0);
        assert_eq!(x.pool(&s), pool + paid);
    }
    let (mut s, x, a) = configured(RU);
    attempt(&mut s, &x, &a).unwrap();
    assert_eq!(x.locked(&s), price::terms(&x.p).unwrap());
    assert_eq!(Ledger::on(&s, &x.d, &x.id()).unwrap().counts(), (2, 0));
    assert_eq!(x.total(&s), EXTRA + 2 * FUNDS);
    assert!(s.get(&subkey(&x.id(), 24)).unwrap().is_some());
    assert_eq!(lane::index::due(&s, &x.d.network, x.p.close_slot).unwrap(), None);
}

#[test]
fn ordinary_liquidity_is_checked_after_reserve_and_before_any_lock() {
    for short in [0u128, 1] {
        let (mut s, x, a) = configured(RU);
        let owner = x.balance(&s, OWNER);
        let lock = price::terms(&x.p).unwrap();
        let result = x.run(&mut s, OWNER, 0, true, |s, cx| {
            let free = money::balance(s, HolderKind::Principal, &OWNER, &x.p.asset)?;
            assert!(free < owner);
            let liquid = price::first_fee(cx, &x.p, x.rate)?;
            let keep = lock + liquid - short;
            // Simulate a preceding spend inside the test overlay. Failed
            // enrollment discards that adjustment with all inner writes.
            money::debit(s, HolderKind::Principal, &OWNER, &x.p.asset, free - keep)?;
            money::credit(s, HolderKind::Principal, &PAYER, &x.p.asset, free - keep)?;
            ordinary::register(s, cx, &x.d, &x.p, x.rate, &a, 0)
        });
        if short == 0 {
            result.unwrap();
            assert_eq!(x.locked(&s), lock);
            assert_eq!(x.total(&s), EXTRA + 2 * FUNDS);
        } else {
            assert!(matches!(result, Err(Fail::Rule(e)) if e.code == codes::FEE_UNCOVERED));
            assert_eq!(x.balance(&s, PAYER), FUNDS);
            no_opening(&s, &x);
        }
    }
}

#[test]
fn price_bound_does_not_convert_an_issuance_shortfall_to_an_approval() {
    let (mut s, mut x, mut a) = configured(RU);
    let (p, rate) = price::tests::quote(&x.params.rules, OWNER, x.p.bound - 1, x.p.session_start, x.p.cutoff, RU);
    x.p = p;
    x.rate = rate;
    x.d.plan = p.commitment();
    a.reservation.capacity.opening_limit = price::terms(&p).unwrap();
    a.receipt = a.reservation.commitment(&x.d, &p, rate).unwrap();
    assert!(matches!(attempt(&mut s, &x, &a), Err(Fail::Rule(e)) if e.code == codes::LIMIT));
    no_opening(&s, &x);
}
