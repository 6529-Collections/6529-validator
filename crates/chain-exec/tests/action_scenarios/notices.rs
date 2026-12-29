//! A NETWORK freeze and lift produce real queue items. Neither processing
//! a notice nor declining a stale one can rewrite the frozen interval.
use super::*;
use chain_exec::{
    consensus::Cx8,
    handlers::champion_governance::{frozen_read, notices},
    items::{ItemCosts, QueueRun},
    system,
};
use chain_state::queue::{self, Item};
use chain_tx::network::{NetworkAction, FREEZE_APPLY, FREEZE_LIFT};

const Q: u8 = 3;
const KIND: u16 = 0x0f23;
const TERM: u64 = 90 * DAY;
const PRICE: u64 = 26_100;

fn vote(x: &mut Run, pair: (u16, u16), code: u16) {
    governance::decide(x, NetworkAction { pair, body: S(vec![b(CH)]) }, code);
}

fn service(x: &mut Run, budget: u64) -> QueueRun {
    let env = Env {
        params: &x.p,
        block: Block { height: x.height, time_ms: x.now },
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let r = timers::replay(&mut x.s, x.height, |s| notices::run(s, &env, budget).unwrap());
    x.height += 1;
    assert_eq!(r.work, PRICE * r.ran.len() as u64);
    r
}

fn check_item(x: &Run, bucket: u64, due: u64) {
    let it = queue::item(&x.s, Q, bucket, 0).unwrap();
    assert_eq!(it, Item { kind: KIND, due_time: due, object_ref: CH, data: vec![] });
    if actions::active(&x.p.rules) {
        assert_eq!(ItemCosts::of(&x.p).cost(&it), PRICE);
    }
}

// The signed ST.6 wake is the same in both cases. Check a fresh renewal
// against the actual proposal record at the anchor and at execution.
#[test]
fn signed_lift_and_stale_notice_feed_the_wake_check() {
    let row = sample(0);
    let time = number(&row["window"]) * MIN;
    let schedule = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let slot = schedule.slot_at_ms(time).unwrap();
    assert_eq!(schedule.slot_start_ms(slot), Some(time));
    for renew in [false, true] {
        let mut x = origin();
        x.height = CREATED + 1;
        x.now = time - 3 * MIN;
        governance::setup(&mut x);
        vote(&mut x, FREEZE_APPLY, 0);
        assert!(frozen_read(&x.s, &CH, x.now).unwrap());
        let end = x.now + TERM;
        check_item(&x, end / MIN, end);
        x.now = time - MIN;
        let lift = x.now / MIN;
        vote(&mut x, FREEZE_LIFT, 0);
        assert!(!frozen_read(&x.s, &CH, x.now).unwrap());
        check_item(&x, lift, x.now);
        // The lift wins a tie. A refused proposal creates no notice and
        // remains open, so try the fresh renewal on the other branch.
        if !renew {
            vote(&mut x, FREEZE_APPLY, 0x3125);
        }
        assert_eq!(queue::head(&x.s, Q).unwrap().pending, 2);
        x.now += SLOT;
        if renew {
            vote(&mut x, FREEZE_APPLY, 0);
        }
        assert_eq!(service(&mut x, PRICE), QueueRun::default());
        let key = [&[0xe1, 0x60][..], &CH].concat();
        let interval = x.s.get(&key).unwrap().unwrap();
        let pending = queue::head(&x.s, Q).unwrap().pending;
        x.now = time;
        typed::put(
            &mut x.s,
            &keys::randao_state(),
            &typed::RandaoState { mix: [0xdd; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: [0xee; 32] },
        )
        .unwrap();
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: time },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let report = timers::replay(&mut x.s, x.height, |s| system::run(s, &env, &Cx8::bare(&schedule, slot)).unwrap());
        x.height += 1;
        assert_eq!(report.champions, PRICE);
        assert!(report.used() >= PRICE);
        assert_eq!(queue::head(&x.s, Q).unwrap().pending, pending - 1);
        assert!(x.s.get(&keys::queue_item(Q, lift, 0)).unwrap().is_none());
        assert_eq!(x.s.get(&key).unwrap(), Some(interval));
        assert_eq!(frozen_read(&x.s, &CH, time).unwrap(), renew);
        let after = x.s.roots();
        assert_eq!(service(&mut x, PRICE), QueueRun::default());
        assert_eq!(x.s.roots(), after);
        let h = branch(&mut x, &row);
        let store = keys::st_store(&id());
        let prior = records::read(&x.s, &store).unwrap();
        let want = if renew { 0x2b2e } else { 0 };
        call(&mut x, &h, &row, Some(want));
        let next = records::read(&x.s, &store).unwrap();
        if renew {
            assert_eq!(prior, next);
        } else {
            assert_eq!(next[4], N(2));
            assert_eq!(next[12], b(word(&row["leafHash"])));
        }
        println!("NOTICE|0F23|3|{lift}|{time}|{}|{renew}|{want:04X}", report.champions);
    }
}

#[test]
fn signed_day_notices_cross_the_cut_without_delaying_a_new_lift() {
    let s = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let slot = s.entries().last().unwrap().activation_slot;
    let cut = s.slot_start_ms(slot).unwrap();
    let mut x = origin();
    x.p = Params::lone(s.rules_at(slot - 1).unwrap().clone());
    x.now = cut - 2 * MIN;
    governance::setup(&mut x);
    vote(&mut x, FREEZE_APPLY, 0);
    let due = x.now + TERM;
    check_item(&x, due / DAY, due);
    x.now += MIN;
    vote(&mut x, FREEZE_LIFT, 0);
    let early = x.now / DAY;
    check_item(&x, early, x.now);
    let prior = x.s.roots();
    assert_eq!(service(&mut x, u64::MAX), QueueRun::default());
    assert_eq!(x.s.roots(), prior);
    x.now = cut;
    x.p = Params::lone(s.rules_at(slot).unwrap().clone());
    assert_eq!(service(&mut x, 0).ran, [(early, 0)]);
    let cursor = keys::work_cursor(KIND, &ZERO32);
    assert!(records::exists(&x.s, &cursor).unwrap());
    check_item(&x, due / DAY, due);
    assert_eq!(queue::head(&x.s, Q).unwrap().pending, 0);
    governance::setup(&mut x);
    x.now += SLOT;
    vote(&mut x, FREEZE_APPLY, 0);
    let later = x.now + TERM;
    check_item(&x, later / MIN, later);
    x.now += SLOT;
    vote(&mut x, FREEZE_LIFT, 0);
    let minute = x.now / MIN;
    check_item(&x, minute, x.now);
    x.now += MIN;
    assert_eq!(service(&mut x, PRICE).ran, [(minute, 0)]);
    // A 90-day gap. The two remaining notices are in distinct clocks.
    // Neither is eligible simply because its due time has been reached.
    x.now = due;
    assert_eq!(service(&mut x, u64::MAX), QueueRun::default());
    assert!(records::exists(&x.s, &cursor).unwrap());
    check_item(&x, due / DAY, due);
    check_item(&x, later / MIN, later);
    x.now = later + SLOT;
    assert_eq!(service(&mut x, 2 * PRICE - 1).ran, [(due / DAY, 0)]);
    assert!(!records::exists(&x.s, &cursor).unwrap());
    assert!(x.s.get(&keys::queue_item(Q, due / DAY, 0)).unwrap().is_none());
    check_item(&x, later / MIN, later);
    x.now += SLOT;
    assert_eq!(service(&mut x, 0).ran, [(later / MIN, 0)]);
    assert_eq!(queue::head(&x.s, Q).unwrap(), queue::Head::default());
    assert!(!frozen_read(&x.s, &CH, x.now).unwrap());
    println!("NOTICE-CUT|{cut}|{early}|{minute}|{}|{}|{PRICE}", due / DAY, later / MIN);
}

#[test]
fn a_freeze_ends_by_time_and_the_next_block_takes_the_ninth_notice() {
    let mut x = origin();
    governance::setup(&mut x);
    let orders = keys::maker_orders(&CH);
    typed::put(&mut x.s, &orders, &typed::MakerOrders { open: 1, counter: 8 }).unwrap();
    for _ in 0..9 {
        vote(&mut x, FREEZE_APPLY, 0);
    }
    assert_eq!(typed::get::<typed::MakerOrders, _>(&x.s, &orders).unwrap().counter, 9);
    let due = x.now + TERM;
    assert!(frozen_read(&x.s, &CH, due - 1).unwrap());
    assert!(!frozen_read(&x.s, &CH, due).unwrap());
    x.now = due;
    assert_eq!(service(&mut x, u64::MAX), QueueRun::default());
    let b = due / MIN;
    assert_eq!(queue::bucket_count(&x.s, Q, b).unwrap(), 9);
    check_item(&x, b, due);
    x.now += MIN;
    let ran = service(&mut x, u64::MAX);
    assert_eq!(ran.ran, (0..8).map(|i| (b, i)).collect::<Vec<_>>());
    assert_eq!(queue::head(&x.s, Q).unwrap(), queue::Head { bucket: b, seq: 8, pending: 1 });
    x.now += SLOT;
    assert_eq!(service(&mut x, 0).ran, [(b, 8)]);
    assert_eq!(queue::head(&x.s, Q).unwrap(), queue::Head::default());
    assert_eq!(queue::bucket_count(&x.s, Q, b).unwrap(), 0);
    assert_eq!(typed::get::<typed::MakerOrders, _>(&x.s, &orders).unwrap().counter, 9);
    let after = x.s.roots();
    x.now += SLOT;
    assert_eq!(service(&mut x, u64::MAX), QueueRun::default());
    assert_eq!(x.s.roots(), after);
    let five_reads = 5 * x.p.rules.prices().read() + 5_000;
    assert!(five_reads <= PRICE);
    println!("NOTICE-NINE|{due}|{}|{PRICE}|{five_reads}", ran.work);
}

#[test]
fn sparse_backlog_and_invalid_notices_are_bounded() {
    let mut x = Run::new();
    let b = x.now / MIN;
    let due = x.now + 65 * MIN;
    let old = Item { kind: KIND, due_time: due, object_ref: CH, data: vec![] };
    let env = Env {
        params: &x.p,
        block: Block { height: x.height, time_ms: x.now },
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let before = x.s.roots();
    timers::replay(&mut x.s, x.height, |s| chain_exec::items::run_item_at(s, &old, &env).unwrap());
    assert_eq!(x.s.roots(), before);
    for i in 0..17 {
        assert_eq!(queue::add_in(&mut x.s, Q, b, due / MIN, old.clone()).unwrap(), (b + 65, i));
    }
    x.now = due + MIN;
    assert_eq!(service(&mut x, u64::MAX), QueueRun::default());
    assert_eq!(queue::head(&x.s, Q).unwrap().bucket, b + 64);
    for count in [8, 8, 1] {
        x.now += SLOT;
        assert_eq!(service(&mut x, u64::MAX).ran.len(), count);
    }
    assert_eq!(queue::head(&x.s, Q).unwrap(), queue::Head::default());
    // A stale notice for an absent freeze is valid. Unknown kinds,
    // nonempty data, and an item in the wrong bucket must stop dispatch.
    for bad in [
        Item { kind: 0x0f20, ..old.clone() },
        Item { data: vec![1], ..old.clone() },
        Item { due_time: due + MIN, ..old },
    ] {
        let mut branch = x.s.fork();
        queue::add_in(&mut branch, Q, due / MIN, due / MIN, bad).unwrap();
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: x.now },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let before = branch.roots();
        assert!(matches!(notices::run(&mut branch, &env, PRICE), Err(chain_exec::ExecError::Invariant(_))));
        assert_eq!(branch.roots(), before);
    }
}
