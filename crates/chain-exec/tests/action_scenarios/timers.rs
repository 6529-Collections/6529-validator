//! System effects have no signer or fee. Compare the run, work, writes
//! and roots with a compact witness and a reopened file store.
use super::*;
use chain_state::state::{Overlay, StateWrite};

#[path = "active_timers.rs"]
mod active;
#[path = "timer_sales.rs"]
mod sales;
#[path = "signed_timers.rs"]
mod signed;

pub(super) fn replay<R: Eq + std::fmt::Debug>(
    state: &mut State,
    height: u64,
    run: impl Fn(&mut dyn StateWrite) -> R,
) -> R {
    let apply = |source: &dyn StateView| {
        let mut target = Overlay::new(source);
        let result = run(&mut target);
        (result, target.into_diff())
    };
    let rec = Recorder::new(state);
    let expected = apply(&rec);
    let mut keys = rec.keys();
    keys.extend(expected.1.keys().cloned());
    let (app, reg) = state.roots();
    let mut witness = State::decode_witness(&state.witness(&keys).encode_witness(), &app, &reg).unwrap();
    assert_eq!(apply(&witness), expected);
    witness.apply(&expected.1).unwrap();
    reopened(state, height, Some(&expected.1), Some(&expected), |s, duplicate| {
        if duplicate {
            assert_eq!(s.roots(), witness.roots());
            None
        } else {
            Some(apply(s))
        }
    });
    state.apply(&expected.1).unwrap();
    assert_eq!(state.roots(), witness.roots());
    expected.0
}

#[test]
fn a_renewed_currency_allowance_survives_the_first_end() {
    use chain_state::queue;
    use chain_tx::{r19_assets as a, wave_ops::BodyField};
    let mut x = Run::new();
    let cur = x.cur();
    assert_eq!(a::END, 0x0f46);
    assert_eq!(chain_tx::holds::HOLD_END, 0x0f41);
    let key = [&[9, 3][..], &person(1), &person(2), &cur].concat();
    let set = |x: &mut Run, until| {
        let body = a::SpendAllowanceSet {
            asset_id: cur,
            spender: person(2),
            amount: 100,
            ops: vec![a::TRANSFER],
            expires_at: until,
        };
        x.request(1, person(1), (a::SET, 1), body.to_value(), 0);
    };
    let draw = |x: &mut Run, code| {
        let body = a::AllowanceTransfer { owner: person(1), asset_id: cur, amount: 5 };
        x.request(2, person(2), (a::TRANSFER, 1), body.to_value(), code);
    };
    let end = T + DAY;
    set(&mut x, end);
    draw(&mut x, 0);
    x.now = end;
    draw(&mut x, 0x2908);
    set(&mut x, end + DAY);
    let replaced = x.s.get(&key).unwrap().unwrap();
    for i in 0..2 {
        let due = end + i * DAY;
        let item = queue::item(&x.s, queue::EXPIRY, due / DAY, 0).unwrap();
        assert_eq!((item.kind, item.object_ref, item.due_time), (a::END, person(1), due));
        assert_eq!(item.data, [person(2), cur].concat());
        let close = (due / DAY + 1) * DAY;
        let ran = x.replay_due(close, false);
        assert_eq!(ran.ran, [(due / DAY, 0)]);
        assert_eq!(ran.work, a::allowance_end());
        if i == 0 {
            assert_eq!(x.s.get(&key).unwrap(), Some(replaced.clone()));
            draw(&mut x, 0);
        } else {
            assert!(!records::exists(&x.s, &key).unwrap());
            draw(&mut x, chain_tx::codes::NOT_FOUND);
        }
    }
    assert_eq!(x.principal_cash(1), BAL - 10);
    assert_eq!(x.principal_cash(2), BAL + 10);
}

#[test]
fn a_posted_anchor_expires_after_seven_live_days() {
    use chain_exec::{consensus::Cx8, halt_clock};
    use chain_state::queue::{self, AI_RECLAIM};
    let mut x = Run::new();
    let minute = (T / 60_000 - 1) as u32;
    let body = S(vec![N(3), N(minute.into()), N(2), N(65535), b([17; 32]), N(2), N(0), N(0), Value::Bytes(vec![])]);
    x.request(1, ZERO32, (0x1020, 1), body.clone(), 0);
    x.request(1, ZERO32, (0x1020, 1), body, 0x3035);
    let key = keys::champion_anchor(minute, &addr(1));
    let posted = x.s.get(&key).unwrap().unwrap();
    let due = T + 7 * DAY;
    let item = queue::item(&x.s, AI_RECLAIM, due / DAY, 0).unwrap();
    assert_eq!((item.kind, item.object_ref, item.due_time), (0x0f50, addr(1), due));
    assert_eq!(queue::head(&x.s, AI_RECLAIM).unwrap().pending, 1);
    let schedule = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let restart = T + DAY + u64::from(x.p.slot_ms);
    let cx = Cx8 {
        parent_slot: schedule.slot_at_ms(T).unwrap(),
        ..Cx8::bare(&schedule, schedule.slot_at_ms(restart).unwrap())
    };
    let mut env = Env {
        params: &x.p,
        block: Block { height: x.height, time_ms: restart },
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    replay(&mut x.s, x.height, |s| halt_clock::decide(s, &env, &cx).unwrap());
    let clock = halt_clock::Clock::read(&x.s, restart).unwrap();
    assert_eq!(clock.halted, DAY);
    let close = (due / DAY + 1) * DAY + clock.halted;
    for at in [close - DAY, close - u64::from(x.p.slot_ms), close, close + DAY] {
        env.block.height += 1;
        env.block.time_ms = at;
        let result = replay(&mut x.s, env.block.height, |s| halt_clock::reclaim(s, &env, 100_000).unwrap());
        if at == close {
            assert_eq!(result.ran, [(due / DAY, 0)]);
            assert_eq!(result.work, 8_700);
            println!("ANCHOR|0F50|16|{due}|{close}|{}|{}", clock.halted, result.work);
        } else {
            assert!(result.ran.is_empty());
            assert_eq!(result.work, 0);
        }
        assert_eq!(x.s.get(&key).unwrap(), (at < close).then(|| posted.clone()));
    }
    assert_eq!(queue::head(&x.s, AI_RECLAIM).unwrap().pending, 0);
}
