//! Hypothetical v2 scheduler only. This uses an approved test decision,
//! an unsigned wallet fixture and the test's enlarged system slice. The
//! priority indexes are projections, not a complete source history.
use super::*;

struct Probe<'a> {
    base: &'a State,
    calls: Cell<u64>,
    reads: Cell<u64>,
    absent: u64,
}

impl StateView for Probe<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let row = StateView::get(self.base, key)?;
        let cost = row.as_ref().map_or(self.absent, |v| chain_tx::work::read_ru_of_size(v.len() as u64));
        self.reads.set(self.reads.get() + cost);
        self.calls.set(self.calls.get() + 1);
        Ok(row)
    }

    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Err(StateError::TooLarge)
    }
}

fn dispatch(s: &mut State, env: &Env<'_>, phase: &str, native: u64) {
    let p = &env.params.rules;
    let prices = p.prices();
    let before = s.roots();
    for budget in [native, WORK - 1] {
        assert_eq!(run_due(s, env, 8, budget).unwrap(), (0, 0));
        assert_eq!(s.roots(), before);
    }
    // A diagnostic bill for this path only. Count every read reaching
    // the source, even the growth meter's lookups. Commit each changed
    // key once. This does not determine computation cost or the fee A.
    let probe = Probe { base: s, calls: Cell::new(0), reads: Cell::new(0), absent: prices.absent() };
    let meter = Meter::new(u64::MAX, 0, u64::from(p.state_ru_per_byte));
    let mut scratch = Overlay::new(&probe);
    let mut measured = Metered::new(&mut scratch, &probe, &meter);
    assert_eq!(run_due(&mut measured, env, 8, WORK).unwrap(), (1, WORK));
    let diff = scratch.into_diff();
    let io = probe.reads.get() + prices.commit() * diff.len() as u64;
    let growth = meter.ru_used();
    assert!(meter.handler_bytes() <= 1_415);
    println!(
        "HYPOTHETICAL|0F20|{}|{phase}|{}|{}|{}|{io}|{growth}|{}|{native}|{WORK}",
        p.version,
        probe.calls.get(),
        diff.len(),
        meter.handler_bytes(),
        io + growth
    );
    let mut replay = s.fork();
    assert_eq!(run_due(&mut replay, env, 1, WORK).unwrap(), (1, WORK));
    s.apply(&diff).unwrap();
    assert_eq!(s.roots(), replay.roots());
    assert_eq!(run_due(s, env, 8, u64::MAX).unwrap(), (0, 0));
    assert_eq!(s.roots(), replay.roots());
}

#[test]
fn hypothetical_paid_hold_crosses_both_indexes_at_max_depth() {
    for mut p in [
        profile(19),
        profile(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION),
        #[cfg(feature = "test-clock")]
        combined(),
    ] {
        let native = p.rules.system_work_ru();
        assert_eq!((p.rules.system_work_bps, native), (1_000, 2_000_000));
        p.rules.system_work_bps = 1_100;
        assert_eq!(p.rules.system_work_ru(), WORK);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let committee = activate_fixture(&mut s, cx);
            let a = scheduled(&mut s, cx, &committee, 1, NOW + 500);
            frozen_until(&mut s, NOW + 40);
            queue::ACTIONS.project_branches(&mut s, NOW + 1000, WORK);
            queue::TIMERS.project_branches(&mut s, NOW + 1000, WORK);
            dispatch(&mut s, &at(cx, 504, NOW + 10), "hold", native);
            queue::ACTIONS.assert_descent(&s);
            assert_held(&s, &p, &a);
            let first = queue::TIMERS.front(&s).unwrap().unwrap();
            assert_eq!((first.digest, first.due, first.seq), (ID, NOW + 40, u64::from(u32::MAX)));
            queue::Heap::renew_last_timer(&mut s, NOW + 2000, WORK);
            let left = CEILING - committee.bill.amount - a.charge.amount - a.hold.amount;
            assert_eq!(budget::remaining(&s, &committee.bill).unwrap(), left);
            let held = s.roots();
            assert_eq!(run_due(&mut s, &at(cx, 505, NOW + 39), 8, WORK).unwrap(), (0, 0));
            assert_eq!(s.roots(), held);
            dispatch(&mut s, &at(cx, 506, NOW + 40), "release", native);
            queue::TIMERS.assert_descent(&s);
            assert_eq!(budget::remaining(&s, &committee.bill).unwrap(), left - PAY);
            assert_eq!(paid(&s, &p), PAY);
            assert_eq!(close_result(&s, &a), a.request.digest);
            assert_eq!(held::head(&s, &ID).unwrap(), None);
        });
    }
}

#[cfg(feature = "test-clock")]
fn combined() -> Params {
    let r = chain_tx::actions::rules(&Rules::v1(chain_tx::actions::NET));
    assert!(chain_tx::actions::active(&r));
    assert_eq!(r.version, 20);
    Params::lone(r)
}

// Exercise the private component under the unmodified combined rule
// parameters. There is still no envelope producer of pending v2 acts.
#[cfg(feature = "test-clock")]
#[test]
fn combined_slice_cannot_admit_a_held_act_even_with_an_approved_quote() {
    let p = combined();
    let native = p.rules.system_work_ru();
    for (quote, expected) in [(200_000, codes::LIMIT), (native, codes::LIMIT), (WORK, codes::NOT_AUTHORIZED_FOR_OBJECT)]
    {
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = transfer(&s, cx, &d, 1, quote);
            prepare(&mut s, &p, &a, quote, NOW + 500);
            let poll = snapshot(a.request.digest, lifecycle::ACT);
            let prior = s.roots();
            authority::fixture::with_act(cx, &a, &d, Some(&poll.ballot), || {
                let result = act(&mut s, cx, &a, Some(&poll));
                assert!(matches!(result, Err(Fail::Rule(e)) if e.code == expected));
            });
            assert_eq!(s.roots(), prior);
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount);
            assert_eq!(paid(&s, &p), 0);
            println!("PENDING-REFUSED|0F20|20|{quote}|{native}|{WORK}|{expected:04X}");
        });
    }
}
