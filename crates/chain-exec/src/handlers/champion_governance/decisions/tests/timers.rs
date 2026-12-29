//! Timers and paid actions share the per-height bounds. A first service
//! can defer a winner but cannot increase the approved payment.
use super::*;

mod depth;

fn scheduled(s: &mut State, cx: &Cx<'_>, d: &Committee, i: u8, until: u64) -> Action {
    let a = transfer(s, cx, d, i, WORK);
    prepare(s, cx.params, &a, WORK, until);
    let prop = snapshot(a.request.digest, lifecycle::ACT);
    schedule(s, cx, d, &a, &prop);
    a
}
fn lift(s: &mut State, t: u64) {
    let f = Freeze {
        since: NOW + 1,
        until: t,
        proposal: [88; 32],
        apply_created: NOW,
        lift_created: t,
        ..Default::default()
    };
    f.store(s, &ID).unwrap();
    released(s, &ID, &f, t).unwrap();
}
fn assert_held(s: &State, p: &Params, a: &Action) {
    assert_eq!(paid(s, p), 0);
    assert_eq!(held::head(s, &ID).unwrap(), Some(a.request.digest));
    assert!(read(s, &receipt(&a.request.digest)).unwrap().is_none());
}
fn close_result(s: &State, a: &Action) -> B32 {
    read_word(s, &receipt(&a.request.digest)).unwrap().unwrap()
}
fn settle(s: &mut State, cx: &Cx<'_>, height: u64, when: u64) -> (u32, u64) {
    let env = at(cx, height, when);
    measure(s, cx.params, "service", 1_415, |s| run_due(s, &env, 1, WORK))
}

#[test]
fn before_close_and_insufficient_work_do_not_advance_either_queue() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(v);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = scheduled(&mut s, cx, &d, 1, NOW + 500);
            let before = s.roots();
            assert_eq!(settle(&mut s, cx, 504, NOW + 9), (0, 0));
            let env = at(cx, 504, NOW + 10);
            assert_eq!(run_due(&mut s, &env, 1, WORK - 1).unwrap(), (0, 0));
            assert_eq!(run_due(&mut s, &env, 0, WORK).unwrap(), (0, 0));
            assert_eq!(s.roots(), before);
            assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
            assert_eq!(paid(&s, &p), PAY);
            assert_eq!(close_result(&s, &a), a.request.digest);
            let after = s.roots();
            assert_eq!(settle(&mut s, cx, 505, NOW + 11), (0, 0));
            assert_eq!(s.roots(), after);
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount - a.charge.amount - PAY);
        });
    }
}

#[test]
fn exact_snapshot_content_and_action_charge_precede_a_pending_receipt() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, WORK);
        prepare(&mut s, &p, &a, WORK, NOW + 500);
        let original = snapshot(a.request.digest, lifecycle::ACT);
        let before = s.roots();
        for i in 0..6 {
            let mut altered = snapshot(a.request.digest, lifecycle::ACT);
            match i {
                0 => altered.ballot.voters[0].0 = [132; 32],
                1 => altered.source = [27; 32],
                2 => altered.ballot.quorum_bps += 1,
                3 => altered.ballot.mode = 1,
                4 => altered.ballot.closes += 1,
                _ => altered.ballot.expires += 1,
            }
            authority::fixture::with_act(cx, &a, &d, Some(&original.ballot), || {
                assert!(act(&mut s, cx, &a, Some(&altered)).is_err());
            });
            assert_eq!(s.roots(), before);
        }
        let mut altered = a.clone();
        altered.charge.amount += 1;
        authority::fixture::with_act(cx, &altered, &d, Some(&original.ballot), || {
            assert!(act(&mut s, cx, &altered, Some(&original)).is_err());
        });
        assert_eq!(s.roots(), before);
        schedule(&mut s, cx, &d, &a, &original);
        let admitted = s.roots();
        assert!(act(&mut s, cx, &a, Some(&original)).is_err());
        assert_eq!(s.roots(), admitted);
    });
}

#[test]
fn no_approval_discards_the_act_even_during_a_pause() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, WORK);
        prepare(&mut s, &p, &a, WORK, NOW + 500);
        let prop = snapshot(a.request.digest, lifecycle::ACT);
        authority::fixture::with_act(cx, &a, &d, Some(&prop.ballot), || act(&mut s, cx, &a, Some(&prop)).unwrap());
        frozen_until(&mut s, NOW + 40);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        assert_eq!(close_result(&s, &a), ZERO32);
        assert!(held::head(&s, &ID).unwrap().is_none());
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount - a.charge.amount);
    });
}

// A refused peek leaves the exact queue and item accounting untouched.
// The outer scheduler must still reserve one bounded probe per invocation.
#[test]
fn no_capacity_does_not_read_and_a_paid_lift_inspection_is_bounded() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = scheduled(&mut s, cx, &d, 1, NOW + 500);
            frozen_until(&mut s, NOW + 100);
            assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
            lift(&mut s, NOW + 20);
            let env = at(cx, 505, NOW + 21);
            let root = s.roots();
            for (limit, available, reads) in [
                (0, WORK, 0),
                (1, 0, 0),
                (1, chain_tx::work::NetworkQuotes::W1.pause_lift - 1, 0),
                (1, chain_tx::work::NetworkQuotes::W1.pause_lift, 8),
                (1, WORK - 1, 8),
            ] {
                let base = Reads { base: &s, calls: Cell::new(0) };
                let mut o = Overlay::new(&base);
                assert_eq!(run_due(&mut o, &env, limit, available).unwrap(), (0, 0));
                assert!(o.into_diff().is_empty());
                assert_eq!(base.calls.get(), reads);
            }
            assert_eq!(s.roots(), root);
            assert_held(&s, &p, &a);
            let mut split = s.fork();
            assert_eq!(run_due(&mut s, &env, 8, WORK).unwrap(), (1, WORK));
            assert_eq!(run_due(&mut split, &env, 1, WORK).unwrap(), (1, WORK));
            assert_eq!(s.roots(), split.roots());
            assert_eq!(paid(&s, &p), PAY);
        });
    }
}

#[test]
fn single_paid_hold_ends_at_exact_expiry_without_waiting_for_a_daily_bucket() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(v);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = scheduled(&mut s, cx, &d, 1, NOW + 500);
            frozen_until(&mut s, NOW + 40);
            assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
            assert_held(&s, &p, &a);
            let charged = d.bill.amount + a.charge.amount + a.hold.amount;
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - charged);
            assert_eq!(fees::daily(&s, &ID, NOW, &a.asset).unwrap(), Some(charged));
            let held = s.roots();
            assert_eq!(settle(&mut s, cx, 505, NOW + 39), (0, 0));
            assert_eq!(s.roots(), held);
            assert_eq!(settle(&mut s, cx, 506, NOW + 40), (1, WORK));
            assert_eq!(paid(&s, &p), PAY);
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - charged - PAY);
            assert_eq!(fees::daily(&s, &ID, NOW, &a.asset).unwrap(), Some(charged));
            assert_eq!(close_result(&s, &a), a.request.digest);
            assert_eq!(held::head(&s, &ID).unwrap(), None);
            assert_eq!(queue::TIMERS.front(&s).unwrap(), None);
        });
    }
}

#[test]
fn earlier_lift_deduplicates_and_recovers_the_remaining_fifo_after_a_cap() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let n = 11u8;
        let all: Vec<_> = (1..=n).map(|i| scheduled(&mut s, cx, &d, i, NOW + 700)).collect();
        frozen_until(&mut s, NOW + 500);
        let system = p.rules.system_work_ru();
        let cap = 8u64.min(system / WORK) as u32;
        assert!(cap > 0);
        let mut count = 0;
        let mut height = 504;
        while count < u32::from(n) {
            let env = at(cx, height, NOW + 10);
            let worked = run_due(&mut s, &env, 100, u64::MAX).unwrap();
            assert_eq!(worked.0, cap.min(u32::from(n) - count));
            assert_eq!(worked.1, u64::from(worked.0) * WORK);
            assert_eq!(run_due(&mut s, &env, 100, u64::MAX).unwrap(), (0, 0));
            count += worked.0;
            height += 1;
        }
        assert_held(&s, &p, &all[0]);
        lift(&mut s, NOW + 20);
        let before = s.roots();
        lift(&mut s, NOW + 20);
        assert_eq!(s.roots(), before);
        let env = at(cx, height, NOW + 20);
        assert_eq!(run_due(&mut s, &env, 1, WORK - 1).unwrap(), (0, 0));
        assert_eq!(s.roots(), before);
        let mut processed = 0;
        while processed < u32::from(n) {
            let env = at(cx, height, NOW + 20);
            let worked = run_due(&mut s, &env, 100, u64::MAX).unwrap();
            assert_eq!(worked.0, cap.min(u32::from(n) - processed));
            processed += worked.0;
            assert_eq!(paid(&s, &p), PAY * u128::from(processed));
            assert_eq!(held::head(&s, &ID).unwrap(), all.get(processed as usize).map(|a| a.request.digest));
            assert_eq!(run_due(&mut s, &env, 100, u64::MAX).unwrap(), (0, 0));
            height += 1;
        }
        assert!(lift::front(&s).unwrap().is_none());
        assert!(queue::TIMERS.front(&s).unwrap().is_none());
        let final_state = s.roots();
        assert_eq!(settle(&mut s, cx, height, NOW + 500), (0, 0));
        assert_eq!(s.roots(), final_state);
    });
}

#[test]
fn an_old_lift_or_an_expired_timer_cannot_pay_during_renewal() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = scheduled(&mut s, cx, &d, 1, NOW + 600);
        frozen_until(&mut s, NOW + 100);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        lift(&mut s, NOW + 20);
        let renewed = Freeze {
            since: NOW + 21,
            until: NOW + 500,
            proposal: [89; 32],
            apply_created: NOW + 21,
            prev_since: NOW + 1,
            prev_until: NOW + 20,
            ..Default::default()
        };
        renewed.store(&mut s, &ID).unwrap();
        let left = budget::remaining(&s, &d.bill).unwrap();
        assert_eq!(settle(&mut s, cx, 505, NOW + 21), (1, chain_tx::work::NetworkQuotes::W1.pause_lift));
        assert_held(&s, &p, &a);
        assert_eq!(settle(&mut s, cx, 506, NOW + 100), (1, WORK));
        assert_eq!(queue::timer(&s, &ID).unwrap().due, NOW + 500);
        assert_held(&s, &p, &a);
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), left);
        assert_eq!(settle(&mut s, cx, 507, NOW + 500), (1, WORK));
        assert_eq!(paid(&s, &p), PAY);
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), left - PAY);
    });
}

#[test]
fn changed_permissions_expired_funding_or_a_new_wake_discard_without_a_second_fee() {
    let p = pending_capacity_fixture(19);
    let (mut original, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut original, cx);
        let a = scheduled(&mut original, cx, &d, 1, NOW + 150);
        frozen_until(&mut original, NOW + 100);
        assert_eq!(settle(&mut original, cx, 504, NOW + 10), (1, WORK));
        let left = budget::remaining(&original, &d.bill).unwrap();
        for issue in 0..6 {
            let mut s = original.fork();
            let mut now = NOW + 100;
            match issue {
                0 => now = NOW + 150,
                1 => now = NOW + DAY_MS,
                2 => s.delete(&keys::address_binding(&[TARGET[0]; 20])).unwrap(),
                3 => s.delete(&keys::provider(&address_word(&[RUNNER[0]; 20]))).unwrap(),
                4 => s.delete(&keys::champion_store(&ID, 0)).unwrap(),
                _ => money::debit(&mut s, HolderKind::Address, &address_word(&[ID[0]; 20]), &a.asset, 500).unwrap(),
            }
            assert_eq!(settle(&mut s, cx, 505, now), (1, WORK));
            assert_eq!(paid(&s, &p), 0);
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), left);
            assert_eq!(close_result(&s, &a), ZERO32);
            assert!(held::head(&s, &ID).unwrap().is_none());
            assert!(queue::TIMERS.front(&s).unwrap().is_none());
        }
    });
}

#[test]
fn reserved_execution_capacity_is_distinct_from_the_approved_price() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let quoted = 200_000;
        let a = transfer(&s, cx, &d, 1, quoted);
        prepare(&mut s, &p, &a, quoted, NOW + 500);
        let prop = snapshot(a.request.digest, lifecycle::ACT);
        schedule(&mut s, cx, &d, &a, &prop);
        let price = u128::from(quoted) * budget::ru_price(&s, &p).unwrap();
        let available = CEILING - d.bill.amount - price;
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), available);
        let before = s.roots();
        assert_eq!(run_due(&mut s, &at(cx, 504, NOW + 10), 1, quoted).unwrap(), (0, 0));
        assert_eq!(s.roots(), before);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), available - PAY);
        assert_eq!(paid(&s, &p), PAY);
    });
}

#[test]
fn the_ordinary_cap_counts_other_outflows_and_all_three_fees_before_payment() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, WORK);
        prepare(&mut s, &p, &a, WORK, NOW + 500);
        let key = keys::champion(&ID);
        let mut record = typed::get::<Champion, _>(&s, &key).unwrap();
        assert_eq!((record.out_day, record.out_today), (DAY, d.bill.amount));
        record.out_today += 42;
        let fees = record.out_today + a.charge.amount + a.hold.amount;
        record.daily_out_cap = fees + PAY;
        typed::put(&mut s, &key, &record).unwrap();
        schedule(&mut s, cx, &d, &a, &snapshot(a.request.digest, lifecycle::ACT));
        frozen_until(&mut s, NOW + 30);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        assert_eq!(typed::get::<Champion, _>(&s, &key).unwrap().out_today, fees);
        let mut restricted = s.fork();
        let mut changed = typed::get::<Champion, _>(&restricted, &key).unwrap();
        changed.daily_out_cap -= 1;
        typed::put(&mut restricted, &key, &changed).unwrap();
        assert_eq!(settle(&mut restricted, cx, 505, NOW + 30), (1, WORK));
        assert_eq!(paid(&restricted, &p), 0);
        assert_eq!(typed::get::<Champion, _>(&restricted, &key).unwrap().out_today, fees);
        assert_eq!(settle(&mut s, cx, 505, NOW + 30), (1, WORK));
        assert_eq!(paid(&s, &p), PAY);
        assert_eq!(typed::get::<Champion, _>(&s, &key).unwrap().out_today, fees + PAY);
        assert_eq!(fees::outflow(&s, &ID, NOW + DAY_MS, 2, 3).unwrap().out_today, 5);
    });
}

#[test]
fn a_lapse_is_read_only_and_must_reach_the_held_head_on_the_current_interval() {
    use super::super::super::{item_cost, run_item, LAPSE};
    use chain_state::queue::Item;
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = scheduled(&mut s, cx, &d, 1, NOW + 500);
        frozen_until(&mut s, NOW + 200);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        let env = at(cx, 505, NOW + 25);
        let item = Item { kind: LAPSE, due_time: NOW + 20, object_ref: ID, data: vec![] };
        assert_eq!(item_cost(&item), 26_100);
        let before = s.roots();
        run_item(&mut s, &item, &env).unwrap();
        assert_eq!(s.roots(), before);
        assert_held(&s, &p, &a);
        lift(&mut s, NOW + 20);
        let valid = s.roots();
        let base = Reads { base: &s, calls: Cell::new(0) };
        run_item(&mut Overlay::new(&base), &item, &env).unwrap();
        assert_eq!(base.calls.get(), 5);
        assert_eq!(s.roots(), valid);
        for slot in [8, 10] {
            let mut damaged = s.fork();
            damaged.delete(&KeyBuilder::new(PENDING).u8(slot).b32(&ID).build()).unwrap();
            let root = damaged.roots();
            assert!(run_item(&mut damaged, &item, &env).is_err());
            assert_eq!(damaged.roots(), root);
        }
        let mut stale = s.fork();
        let mut f = Freeze::load(&stale, &ID).unwrap();
        f.proposal = [35; 32];
        f.store(&mut stale, &ID).unwrap();
        assert!(run_item(&mut stale, &item, &env).is_err());
        assert_eq!(settle(&mut s, cx, 506, NOW + 26), (1, WORK));
        assert_eq!(paid(&s, &p), PAY);
        let paid_root = s.roots();
        run_item(&mut s, &item, &at(cx, 507, NOW + 27)).unwrap();
        assert_eq!(s.roots(), paid_root);
    });
}

#[test]
fn a_network_lift_marks_only_and_an_interrupted_overlay_replays_identically() {
    use super::super::super::{action_hash, execute_freeze, network, LIFT};
    use crate::typed::{Proposal as Protocol, Proposal2};
    struct Interrupted<'a> {
        state: &'a mut dyn StateWrite,
        allowed: usize,
    }
    impl StateView for Interrupted<'_> {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
            self.state.get(key)
        }
        fn range_counted(&self, k: &[u8], n: u64) -> Result<Entries, StateError> {
            self.state.range_counted(k, n)
        }
    }
    impl StateWrite for Interrupted<'_> {
        fn set(&mut self, k: &[u8], v: Vec<u8>) -> Result<(), StateError> {
            self.allowed = self.allowed.checked_sub(1).ok_or(StateError::TooLarge)?;
            self.state.set(k, v)
        }
        fn delete(&mut self, k: &[u8]) -> Result<(), StateError> {
            self.allowed = self.allowed.checked_sub(1).ok_or(StateError::TooLarge)?;
            self.state.delete(k)
        }
    }
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = scheduled(&mut s, cx, &d, 1, NOW + 500);
        frozen_until(&mut s, NOW + 300);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        let before = s.roots();
        let proposal = Proposal2 {
            account: network::account(),
            op_type: LIFT,
            op_version: 1,
            action: ID.to_vec(),
            action_hash: action_hash(LIFT, &ID),
            status: Protocol::OPEN,
            created_ms: NOW + 4,
            expires_ms: NOW + 100,
            ..Default::default()
        };
        let call = |s: &mut dyn StateWrite, m: &Meter| {
            let c = Cx {
                header: cx.header,
                tx_id: cx.tx_id,
                signer: cx.signer,
                block: &Block { height: 505, time_ms: NOW + 20 },
                params: cx.params,
                tdh: cx.tdh,
                rosters: cx.rosters,
                meter: m,
                fee: None,
                entry_ordinal: cx.entry_ordinal,
                cosigners: &[],
                signer_key: None,
                signed: &[],
            };
            execute_freeze(s, &c, &[171; 32], &proposal)
        };
        for allowed in 0..3 {
            let result = atomic(&mut s, |s| call(&mut Interrupted { state: s, allowed }, &Meter::unlimited()));
            assert!(matches!(result, Err(Fail::Stop(_))));
            assert_eq!(s.roots(), before);
            assert_held(&s, &p, &a);
        }
        let meter = Meter::new(133_399, 0, 0);
        assert!(atomic(&mut s, |s| call(s, &meter)).is_err());
        assert_eq!(s.roots(), before);
        let mut replay = s.fork();
        let exact = Meter::new(133_400, 0, 0);
        measure(&mut s, &p, "lift", 1_334, |s| atomic(s, |s| call(s, &exact)));
        assert_eq!(exact.op_work(), 133_400);
        assert_held(&s, &p, &a);
        assert!(lift::front(&s).unwrap().is_some());
        atomic(&mut replay, |s| call(s, &Meter::unlimited())).unwrap();
        assert_eq!(s.roots(), replay.roots());
        for branch in [&mut s, &mut replay] {
            assert_eq!(settle(branch, cx, 506, NOW + 20), (1, WORK));
            assert_eq!(paid(branch, &p), PAY);
        }
        assert_eq!(s.roots(), replay.roots());
    });
}

// The same snapshot selects the committee and approves the NETWORK
// proposals. Use one funded test voter with weight 10 of the total 14.
pub(crate) fn paid_hold(
    version: u32,
    payer: B32,
    dispatch: impl Fn(&mut State, &Params, &dyn RosterLists, B32, u64, u64, ((u16, u16), u64)) -> u64,
) {
    use crate::{
        consensus::{
            roster::{root, top_of, verify_list},
            RosterEntry,
        },
        error::ExecError,
        typed::Roster,
    };
    use chain_tx::{
        hash::word_address,
        network::{FREEZE_APPLY as APPLY, FREEZE_LIFT as LIFT},
    };

    struct Weighted(Vec<RosterEntry>);

    impl RosterLists for Weighted {
        fn len(&self, day: u32) -> Result<u32, ExecError> {
            assert_eq!(day, DAY);
            Ok(self.0.len() as u32)
        }

        fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
            assert_eq!(day, DAY);
            Ok(self.0[i as usize])
        }

        fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
            assert_eq!(*top, top_of(&self.0)?);
            self.entry(day, i)
        }
    }

    let p = pending_capacity_fixture(version);
    let (mut s, original) = setup(5, &p);
    let mut entries: Vec<_> = (0..5).map(|i| original.entry(DAY, i).unwrap()).collect();
    entries[0].account = payer;
    entries[0].weight = 10;
    let address = word_address(&payer).unwrap();
    let person =
        Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: address, ..Default::default() };
    let binding = AddressBinding { principal_id: [31; 32], via: 1, ..Default::default() };
    typed::put(&mut s, &keys::principal(&binding.principal_id), &person).unwrap();
    typed::put(&mut s, &keys::address_binding(&address), &binding).unwrap();
    let top = top_of(&entries).unwrap();
    let record =
        Roster { keys: 5, accounts: 5, w: 14, x: 14, f: 0, top, roster_root: root(DAY, 5, &top, 14, 14, 0), flags: 0 };
    verify_list(DAY, &record, &entries).unwrap();
    typed::put(&mut s, &keys::roster(DAY), &record).unwrap();
    let list = Weighted(entries);
    context(&p, &list, |cx| {
        let committee = activate_fixture(&mut s, cx);
        let mut control = s.fork();
        let action = scheduled(&mut s, cx, &committee, 1, NOW + 500);
        frozen_until(&mut s, NOW + 300);
        frozen_until(&mut control, NOW + 300);
        assert_eq!(settle(&mut s, cx, 504, NOW + 10), (1, WORK));
        assert_held(&s, &p, &action);

        // The first waiting action creates a cold 135-byte index and
        // 175-byte marker on top of the unheld execution's state growth.
        // Charge the actual dispatch under the native profile.
        let native = profile(version);
        let run = |s: &mut State, nonce, pair, work| dispatch(s, &native, &list, ID, NOW, nonce, (pair, work));
        let unheld = run(&mut control, 0, LIFT, 67_100);
        assert!(lift::front(&control).unwrap().is_none());
        let held_bytes = run(&mut s, 0, LIFT, 133_400);
        assert_eq!(held_bytes, unheld + 310);
        assert_held(&s, &p, &action);
        assert!(lift::front(&s).unwrap().is_some());

        // A second pause before service makes the first marker stale.
        // Removing it costs one lift unit and cannot pay the held action.
        let mut paused = s.fork();
        run(&mut paused, 4, APPLY, 67_900);
        assert_eq!(settle(&mut paused, cx, 514, NOW + 32), (1, chain_tx::work::NetworkQuotes::W1.pause_lift));
        assert!(lift::front(&paused).unwrap().is_none());
        assert_held(&paused, &p, &action);
        run(&mut paused, 8, LIFT, 133_400);
        assert_held(&paused, &p, &action);

        for (state, height, ms) in [(&mut s, 509, NOW + 24), (&mut paused, 519, NOW + 40)] {
            assert_eq!(settle(state, cx, height, ms), (1, WORK));
            assert_eq!(paid(state, &p), PAY);
            assert!(held::head(state, &ID).unwrap().is_none());
            assert!(lift::front(state).unwrap().is_none());
            let roots = state.roots();
            assert_eq!(settle(state, cx, height + 1, NOW + 301), (0, 0));
            assert_eq!(state.roots(), roots);
            assert_eq!(paid(state, &p), PAY);
        }
    });
}
