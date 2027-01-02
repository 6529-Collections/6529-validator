//! Paid register decisions use ordinary NETWORK approvals. Only the rule
//! selections, balances, live lines and roster are supplied by the fixture.
use super::*;
use crate::eth::lines;
use chain_state::state::StateView;
use chain_tx::r19_bridge::{network_work_in, registered_ends, REGISTER};

const NOTICE: u64 = 604_800;
const INDEX: [u8; 2] = [0x1c, 7];

fn action(i: u8, clear: u64) -> NetworkAction {
    NetworkAction {
        pair: (REGISTER, 1),
        body: Value::Struct(vec![
            Value::Uint(i.into()),
            Value::Bytes(vec![i; 20]),
            Value::Uint(u128::from(clear != 0)),
            Value::Uint(clear.into()),
        ]),
    }
}

fn proposal(i: u8, clear: u64, ms: u64) -> NetworkCreate {
    NetworkCreate { account: account(), expires_at: ms + 8 * DAY, creator_indices: vec![0], action: action(i, clear) }
}

fn inspect(s: &State, i: u8, due: Option<u64>, mask: u32) {
    let notice = due.map(|t| [&[0x1c, 6, 0, 1][..], &t.to_be_bytes()].concat());
    assert_eq!(s.get(&[0x1c, 6, 0, i]).unwrap(), notice);
    let expected = (mask != 0).then(|| [&[0x1c, 7, 0, 1][..], &mask.to_be_bytes()].concat());
    assert_eq!(s.get(&INDEX).unwrap(), expected);
    for j in [0, i] {
        assert_eq!(s.get(&[0xe1, 0x80, 0, j]).unwrap(), None);
    }
    assert!(s.get(&[0x1c, 6, 0, 0]).unwrap().is_none());
}

fn reloaded(s: &State) -> State {
    let mut copy = State::new();
    for (k, v) in s.entries().unwrap() {
        copy.set(&k, v).unwrap();
    }
    assert_eq!(s.roots(), copy.roots());
    copy
}

#[test]
fn existing_move_blocks_notice_and_notice_blocks_new_bindings() {
    let p = selected(20, true, true);
    for reg in [1, 2] {
        let mut s = world();
        exercise(&mut s, &p, &p, action(reg, 0), 800, None);
        exercise(&mut s, &p, &p, create_line(), 800, Some(0x2d08));
        inspect(&s, reg, Some(TIME / 1000 + NOTICE), 1 << (reg - 1));
    }
    let mut movable = world();
    exercise(&mut movable, &p, &p, create_line(), 800, None);
    for reg in [2, 3] {
        let mut held = movable.fork();
        exercise(&mut held, &p, &p, action(reg, 0), 800, None);
        exercise(&mut held, &p, &p, next(), 800, Some(0x2d08));
        inspect(&held, reg, Some(TIME / 1000 + NOTICE), 1 << (reg - 1));
    }
    exercise(&mut movable, &p, &p, next(), 800, None);
    exercise(&mut movable, &p, &p, action(3, 0), 800, Some(0x2d0b));
    inspect(&movable, 3, None, 0);
}

#[test]
fn live_during_notice_preserves_the_last_append_through_its_full_tail() {
    let p = selected(20, true, false);
    let mut s = world();
    open(&mut s, &p.rules);
    exercise(&mut s, &p, &p, action(2, 0), 800, None);
    let id = exercise(&mut s, &p, &p, eth_call(&[1], NOTICE as u32, 86_400, 0), 800, None);
    let entry = read_request(&s, &p.rules, 0, id, eth_outbox::kind::CALL);
    let due = TIME / 1000 + NOTICE;
    assert!(entry.expires_at > due);
    let mut out = lines::Listed::default();
    lines::finish_registers(&mut s, &p.rules, (due + 1) * 1000, &mut out).unwrap();
    let line = lines::line(&s, 2).unwrap().unwrap();
    assert_eq!((line.state, line.end_time), (state::ENDED, entry.expires_at + 86_400));
    inspect(&s, 2, None, 0);
    assert_eq!(lines::deliver(&s).unwrap().unwrap().ending, 2);
}

#[test]
fn duplicate_and_wrong_line_requests_never_change_the_notice() {
    let p = selected(20, false, false);
    let mut s = funded(&p, &p);
    for (nonce, reg, result) in [(0, 3, 0), (3, 3, 0x2d0a)] {
        let id = at(&p, nonce * 1_000, 800).propose(&mut s, action(reg, 0), nonce);
        at(&p, (nonce + 1) * 1_000, 800).approve(&mut s, id, nonce + 1);
        at(&p, (nonce + 2) * 1_000, 800).dispatch(&mut s, id, nonce + 2, result);
        inspect(&s, 3, Some(TIME / 1000 + 2 + NOTICE), 4);
    }
    for i in [4, 33] {
        exercise(&mut world(), &p, &p, action(i, 0), 800, Some(0x1002));
    }
}

fn open(s: &mut State, r: &Rules) {
    let head = chain_tx::eth_input::EthHead { number: 64, timestamp: 1_000, ..Default::default() };
    typed::put(s, &keys::eth_input(), &typed::EthInput { head, ..Default::default() }).unwrap();
    lines::open(s, r).unwrap();
}

#[test]
fn proposal_and_storage_have_distinct_lifetimes() {
    for v in [19, 20, 21, SWITCH] {
        let r = selected(v, false, false).rules;
        assert!(r.joint_19());
        let active = matches!(v, 20 | 21);
        assert_eq!(r.outbound_authorizations(), active);
        assert_eq!(registered_ends(&r), v != 19);
        assert!(!r.runs(REGISTER, 1));
        for clear in [0, NOTICE] {
            let c = proposal(3, clear, TIME);
            assert_eq!(network::listed(&r, c.action.pair), active);
            assert_eq!(c.check(&r).is_ok(), active);
            let admitted = work::admission_op_work(&Op::NetworkCreate(c), &r);
            let extra = if clear == 0 { 500 } else { 2 * r.prices().read() };
            assert_eq!(admitted, active.then_some(network::create_work(1) + extra));
        }
        let mut wrong = r.clone();
        wrong.network_id = [0xf8; 32];
        assert!(!registered_ends(&wrong));
        let mut partial = r;
        partial.ops.retain(|pair| *pair != (0x010c, 2));
        assert!(!registered_ends(&partial));
    }
}

#[test]
fn paid_decide_clear_and_replay_charge_the_selected_rules() {
    let p = selected(20, false, false);
    let r = &p.rules;
    let mut s = funded(&p, &p);
    let (ru, bytes) = network_work_in(REGISTER, r).unwrap();
    assert_eq!((ru, bytes), (300_000, 154));
    let bounds = network::execute_bound(r);
    assert!(bounds.0 >= work::NetworkQuotes::W1.execute + ru && bounds.1 >= bytes);
    let due = TIME / 1000 + 2 + NOTICE;
    let mut create_work = vec![];
    for (n, clear) in [(0, 0), (4, due)] {
        let step = |j| at(&p, 1_000 * (n + j), 800);
        let create = Op::NetworkCreate(proposal(3, clear, step(0).ms));
        let (tid, charged, _) = step(0).pay_measured(&mut s, create, n, 0);
        create_work.push(charged);
        let id = ids::proposal_id(&tid);
        step(1).approve(&mut s, id, n + 1);
        let (paid, growth) = step(2).dispatch(&mut s, id, n + 2, 0);
        let (base, retry_growth) = step(3).dispatch(&mut s, id, n + 3, codes::PROPOSAL_CLOSED);
        assert_eq!((paid - base, retry_growth), (ru, 0));
        assert_eq!(growth, if clear == 0 { bytes } else { 0 });
        s = reloaded(&s);
        inspect(&s, 3, (clear == 0).then_some(due), if clear == 0 { 4 } else { 0 });
        opening(&s, &p, &INDEX, n + 3);
        opening(&s, &p, &[0x1c, 6, 0, 3], n + 3);
        assert!(lines::register_live(&s, 3).unwrap());
    }
    assert_eq!(create_work[1] - create_work[0], 2 * r.prices().read() - 500);
    at(&p, 8_000, 800).pay(&mut s, Op::NetworkCreate(proposal(3, due, TIME + 8_000)), 8, 0x2d0d);
    inspect(&s, 3, None, 0);
}

#[test]
fn switch_finishes_approved_notice_but_cannot_execute_an_open_proposal() {
    let p = selected(20, false, false);
    let next = selected(SWITCH, false, false);
    let mut s = funded(&p, &next);
    open(&mut s, &p.rules);
    let id = at(&p, 0, 800).propose(&mut s, action(3, 0), 0);
    at(&p, 1_000, 800).approve(&mut s, id, 1);
    at(&next, 2_000, 800).dispatch(&mut s.fork(), id, 2, codes::PROPOSAL_CLOSED);
    at(&p, 2_999, 800).dispatch(&mut s, id, 2, 0);
    let due = TIME / 1000 + 2 + NOTICE;
    for r in [&p.rules, &next.rules] {
        let mut branch = reloaded(&s);
        let mut pre = lines::Listed::default();
        lines::finish_registers(&mut branch, r, due * 1000 - 1, &mut pre).unwrap();
        assert_eq!(pre.work, 2 * r.prices().read());
        inspect(&branch, 3, Some(due), 4);
        let mut out = lines::Listed::default();
        lines::finish_registers(&mut branch, r, due * 1000, &mut out).unwrap();
        assert_eq!(out.work, 6 * r.prices().read());
        inspect(&branch, 3, None, 0);
        let line = lines::line(&branch, 3).unwrap().unwrap();
        assert_eq!((line.state, line.end_time), (state::ENDED, due + 86_400));
        assert_eq!(lines::deliver(&branch).unwrap().unwrap().ending, 4);
        let roots = branch.roots();
        lines::finish_registers(&mut branch, r, due * 1000 + 1, &mut out).unwrap();
        assert_eq!(branch.roots(), roots);
    }
}

#[test]
fn code_change_drops_just_the_proved_hold_even_after_reload() {
    let p = selected(20, false, false);
    let r = &p.rules;
    let mut s = world();
    open(&mut s, r);
    let mut last = lines::line(&s, 3).unwrap().unwrap();
    last.account = [32; 20];
    typed::put(&mut s, &keys::eth_line(32), &last).unwrap();
    typed::put(&mut s, &keys::eth_line_of(&last.account), &EthLineOf { line: 32 }).unwrap();
    exercise(&mut s, &p, &p, action(32, 0), 800, None);
    exercise(&mut s, &p, &p, action(3, 0), 800, None);
    let due = TIME / 1000 + NOTICE;
    inspect(&s, 32, Some(due), 0x8000_0004);
    inspect(&s, 3, Some(due), 0x8000_0004);
    s = reloaded(&s);
    let mut reads = 0;
    let changed = lines::prove_effects(&mut s, r, 32, last, 17, None, TIME + 2_000, &mut || {
        reads += 1;
        Ok(())
    });
    assert_eq!(changed.unwrap(), lines::Proved::Changed);
    assert_eq!(1 + reads, work::bridge::LINE_READS);
    let stopped = lines::line(&s, 32).unwrap().unwrap();
    assert_eq!((stopped.code_changed, stopped.end_time), (1, TIME / 1000 + 2 + 86_400));
    inspect(&s, 32, None, 4);
    inspect(&s, 3, Some(due), 4);
    assert_eq!(lines::deliver(&s).unwrap().unwrap().ending, 1 << 31);
    let mut out = lines::Listed::default();
    lines::finish_registers(&mut s, r, due * 1000, &mut out).unwrap();
    inspect(&s, 3, None, 0);
    assert_eq!(lines::deliver(&s).unwrap().unwrap().ending, 0x8000_0004);
    assert_eq!(lines::line(&s, 32).unwrap(), Some(stopped));
}

#[test]
fn malformed_notice_or_index_fails_without_repairing_state() {
    let p = selected(20, false, false);
    let mut s = world();
    exercise(&mut s, &p, &p, action(3, 0), 800, None);
    let end = [0x1c, 6, 0, 3];
    assert_eq!(s.set(&end, vec![0; 12]), Err(chain_state::state::StateError::ValueFamily));
    for (key, value) in [
        (&end[..], None),
        (&end[..], Some(vec![0x1c, 6, 0, 1, 1])),
        (&end[..], Some([&[0x1c, 6, 0, 1][..], &[0; 8]].concat())),
        (&INDEX[..], Some(vec![0x1c, 7, 0, 2, 0, 0, 0, 4])),
        (&INDEX[..], Some(vec![0x1c, 7, 0, 1, 0, 0, 0, 0])),
        (&INDEX[..], Some(vec![0x1c, 7, 0, 1, 0, 0, 0, 5])),
    ] {
        let mut broken = s.fork();
        match value {
            Some(v) => broken.set(key, v).unwrap(),
            None => broken.delete(key).unwrap(),
        };
        let before = broken.roots();
        let mut out = lines::Listed::default();
        assert!(lines::finish_registers(&mut broken, &p.rules, TIME, &mut out).is_err());
        assert_eq!(broken.roots(), before);
    }
    s.delete(&INDEX).unwrap();
    let clear = action(3, TIME / 1000 + NOTICE);
    assert!(matches!(
        crate::handlers::r19_bridge::check_network_create(&s, &p.rules, REGISTER, &clear.body),
        Err(Fail::Stop(ExecError::Invariant(_)))
    ));
}
