//! Check the same paired histories used by committee formation, a
//! pending payment, and a protected mandate before its grant is read.
use super::*;

fn totals(p: &Params) -> (Vec<u8>, Vec<u8>) {
    (
        KeyBuilder::new(0xe156).b32(&ID).u64(DAY.into()).build(),
        KeyBuilder::new(ACTS).u8(2).b32(&ID).u64(DAY.into()).b32(&p.currency_asset).build(),
    )
}

#[test]
fn first_real_charge_pairs_an_explicit_zero_with_the_fee() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(v);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let (principal, fee) = totals(&p);
            assert_eq!(principal.len() + 4 + 16 + 64, 126);
            assert!(read(&s, &principal).unwrap().is_none());
            assert!(read(&s, &fee).unwrap().is_none());
            let d = activate_fixture(&mut s, cx);
            assert_eq!(read_word(&s, &principal).unwrap(), Some(0u128.to_be_bytes()));
            assert_eq!(read_word(&s, &fee).unwrap(), Some(d.bill.amount.to_be_bytes()));
            assert_eq!(
                fees::aggregate::current(&s, &ID, NOW, &p.currency_asset, d.bill.amount).unwrap(),
                (0, d.bill.amount)
            );
            assert!(fees::aggregate::opening(&s, &ID, NOW + DAY_MS, &p.currency_asset).unwrap());
        });
    }
}

#[test]
fn unrelated_outflow_before_first_charge_neither_spends_nor_replaces_authority() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let k = keys::champion(&ID);
        let mut champion = typed::get::<Champion, _>(&s, &k).unwrap();
        champion.out_day = DAY;
        champion.out_today = 4;
        typed::put(&mut s, &k, &champion).unwrap();
        let selection = roster::select(&s, cx, &ID).unwrap();
        let d = candidate(cx, &selection);
        budget::seed(&mut s, &d.bill, CEILING, NOW..NOW + 1000, 0, 0, &p).unwrap();
        let initial = s.roots();
        authority::fixture::with_committee(cx, &d, &selection, || {
            let answer = install(&mut s, cx, &d);
            assert!(matches!(answer, Err(Fail::Rule(e)) if e.code == 0x311d));
        });
        assert_eq!(s.roots(), initial);
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING);
        assert!(fees::aggregate::opening(&s, &ID, NOW + DAY_MS, &p.currency_asset).unwrap());
    });
}

#[test]
fn an_existing_authorized_payment_cannot_silently_restart_the_day() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 0);
        prepare(&mut s, &p, &a, 0, NOW + 500);
        let (principal, fee) = totals(&p);
        for absent in [vec![&principal], vec![&fee], vec![&principal, &fee]] {
            let mut replica = s.fork();
            for k in absent {
                replica.delete(k).unwrap();
            }
            let before = replica.roots();
            authority::fixture::with_act(cx, &a, &d, None, || {
                let result = act(&mut replica, cx, &a, None);
                assert!(matches!(result, Err(Fail::Rule(e)) if e.code == 0x311d));
            });
            assert_eq!(replica.roots(), before);
        }
        // Existing validated totals are separate from unrelated outflow.
        let k = keys::champion(&ID);
        let mut champion = typed::get::<Champion, _>(&s, &k).unwrap();
        champion.out_today += 4;
        typed::put(&mut s, &k, &champion).unwrap();
        authority::fixture::with_act(cx, &a, &d, None, || act(&mut s, cx, &a, None).unwrap());
        let expected = d.bill.amount + a.charge.amount;
        assert_eq!(fees::aggregate::current(&s, &ID, NOW, &a.asset, a.charge.amount).unwrap(), (PAY, expected));
        assert_eq!(typed::get::<Champion, _>(&s, &k).unwrap().out_today, PAY + expected + 4);
    });
}

#[test]
fn incomplete_paid_history_never_discards_a_pending_payment() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 200_000);
        prepare(&mut s, &p, &a, 200_000, NOW + 500);
        schedule(&mut s, cx, &d, &a, &snapshot(a.request.digest, lifecycle::ACT));
        let (principal, fee) = totals(&p);
        for frozen in [false, true] {
            for absent in [&principal, &fee] {
                let mut replica = s.fork();
                replica.delete(absent).unwrap();
                if frozen {
                    frozen_until(&mut replica, NOW + 30);
                }
                let before = replica.roots();
                let attempted = run_due(&mut replica, &at(cx, 504, NOW + 10), 1, WORK);
                assert!(matches!(attempted, Err(Fail::Stop(_))));
                assert_eq!(replica.roots(), before);
            }
        }
        let retained = s.roots();
        let mut replay = s.fork();
        assert_eq!(replay.roots(), retained);
        assert_eq!(run_due(&mut replay, &at(cx, 504, NOW + 10), 1, WORK).unwrap(), (1, WORK));
        assert_eq!(paid(&replay, &p), PAY);
        assert_eq!(s.roots(), retained);
    });
}

// An accepted pending charge must always retain its backing records.
// Losing either record cannot be interpreted as an expired authorization.
#[test]
fn a_missing_prepaid_budget_or_quote_stops_without_consuming_the_held_action() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 200_000);
        prepare(&mut s, &p, &a, 200_000, NOW + 500);
        schedule(&mut s, cx, &d, &a, &snapshot(a.request.digest, lifecycle::ACT));
        let budget = KeyBuilder::new(0xe172).u8(1).b32(&a.charge.budget).build();
        let quote = KeyBuilder::new(0xe172).u8(2).b32(&a.charge.quote).build();
        for (height, time) in [(504, NOW + 10), (505, NOW + 40)] {
            for key in [&budget, &quote] {
                let mut damaged = s.fork();
                damaged.delete(key).unwrap();
                let before = damaged.roots();
                let result = run_due(&mut damaged, &at(cx, height, time), 1, WORK);
                assert!(matches!(result, Err(Fail::Stop(_))));
                assert_eq!(damaged.roots(), before);
                assert_eq!(paid(&damaged, &p), 0);
            }
            if height == 504 {
                frozen_until(&mut s, NOW + 40);
                assert_eq!(run_due(&mut s, &at(cx, height, time), 1, WORK).unwrap(), (1, WORK));
                assert_eq!(held::head(&s, &ID).unwrap(), Some(a.request.digest));
            }
        }
        assert_eq!(run_due(&mut s, &at(cx, 505, NOW + 40), 1, WORK).unwrap(), (1, WORK));
        assert_eq!(paid(&s, &p), PAY);
    });
}

// Ordinary grant accounting shares the daily records but does not
// repeat the envelope's cap charge. Exercise both issuance profiles.
#[test]
fn grant_day_cold_warm_replay_and_missing_history() {
    use crate::champions::{check_cap, envelope, grant_day_work, Whose};
    let who = Whose { champion: ID, wallet: [ID[0]; 20], via_wallet: false };
    let key = keys::champion(&ID);
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut state, _) = setup(5, &p);
        let (paid, fee) = totals(&p);
        for (previous, actual, cap, bytes, writes, ru) in [(0, 7, 11, 285, 2, 42850), (7, 9, 13, 0, 1, 21700)] {
            let reads = Reads { base: &state, calls: Cell::new(0) };
            let day = GrantDay::load(&Overlay::new(&reads), ID, NOW, p.currency_asset).unwrap();
            assert_eq!(reads.calls.get(), 4);
            assert_eq!(day.growth(), bytes);
            let work = grant_day_work(&p.rules, bytes != 0) + bytes * u64::from(p.rules.state_ru_per_byte);
            assert_eq!(work, ru);

            let record = typed::get::<Champion, _>(&state, &key).unwrap();
            let out = record.out_today;
            assert!(check_cap(&record, record.daily_out_cap - out + 1, NOW).is_err());
            check_cap(&record, cap, NOW).unwrap();
            let mut charged = Overlay::new(&state);
            envelope(&mut charged, &who, record, cap, NOW).unwrap();
            let mut ledger = Overlay::new(&charged);
            day.record(&mut ledger, charged.diff(), actual).unwrap();
            assert_eq!(ledger.diff().len(), writes);
            assert_eq!(crate::work::new_state_bytes(&charged, ledger.diff()).unwrap(), bytes);
            let entries = ledger.into_diff();
            charged.absorb(entries);
            let replay = GrantDay::load(&state, ID, NOW, p.currency_asset).unwrap();
            let mut again = Overlay::new(&charged);
            assert!(replay.record(&mut again, charged.diff(), actual).is_err());
            assert!(again.diff().is_empty());
            let changes = charged.into_diff();
            state.apply(&changes).unwrap();
            let subject = typed::get::<Champion, _>(&state, &key).unwrap();
            assert_eq!(subject.out_today, out + cap);
            let totals = fees::aggregate::current(&state, &ID, NOW, &p.currency_asset, actual).unwrap();
            assert_eq!(totals, (0, previous + actual));
            for missing in [vec![&paid], vec![&fee], vec![&paid, &fee]] {
                let mut bad = state.fork();
                for k in missing {
                    bad.delete(k).unwrap();
                }
                assert!(
                    matches!(GrantDay::load(&bad, ID, NOW, p.currency_asset), Err(Fail::Rule(e)) if e.code == 0x311d)
                );
            }
        }
        assert_eq!(GrantDay::load(&state, ID, NOW + DAY_MS, p.currency_asset).unwrap().growth(), 285);
    }
}

#[test]
fn grant_day_keeps_prior_principal_and_fee() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 0);
        prepare(&mut s, &p, &a, 0, NOW + 500);
        authority::fixture::with_act(cx, &a, &d, None, || act(&mut s, cx, &a, None).unwrap());
        let day = GrantDay::load(&s, ID, NOW, p.currency_asset).unwrap();
        let k = keys::champion(&ID);
        let mut c = typed::get::<Champion, _>(&s, &k).unwrap();
        c.out_today += 4;
        let mut charged = Overlay::new(&s);
        typed::put(&mut charged, &k, &c).unwrap();
        let mut ledger = Overlay::new(&charged);
        day.record(&mut ledger, charged.diff(), 3).unwrap();
        assert_eq!(ledger.diff().len(), 1);
        assert_eq!(
            fees::aggregate::current(&ledger, &ID, NOW, &p.currency_asset, 3).unwrap(),
            (PAY, d.bill.amount + a.charge.amount + 3)
        );
    });
}

#[test]
fn grant_day_reservation_is_confined_to_direct_unsponsored_term_keys() {
    for version in [18, 19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        for own_champion in [false, true] {
            for term_key in [0, 6100] {
                let terms = crate::champions::ChampionTerms {
                    read: 3700,
                    term_key,
                    term_key_least: 15000,
                    one_key: 0,
                    own_champion,
                };
                for mode in 0..=3 {
                    let covered = own_champion && term_key > 0 && version >= 19 && matches!(mode, 0 | 3);
                    assert_eq!(terms.grant_day(&p.rules, mode), covered);
                    let extra = if covered { 42850 } else { 0 };
                    assert_eq!(terms.bound_for(&p.rules, mode), terms.bound() + extra);
                }
            }
        }
    }
}
