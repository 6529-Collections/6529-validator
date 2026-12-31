//! The expiry queue can reach a closed posting before or after the
//! retirement walk. Only the indexed walk can touch its original deposit.
use super::*;

const DEPOSIT: u128 = COIN / 10;

fn post(x: &mut Run, at: u64) -> B32 {
    x.now = at - 60_000;
    let cid = Value::Bytes([&[1, 0x55, 0x12, 32][..], &[9; 32]].concat());
    let body = S(vec![b([1; 32]), b([2; 32]), cid, N((at + 60_000).into())]);
    let id = ids::object_id(&x.pay(1, actions::POST, body), 0, 0x1206);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), DEPOSIT);
    assert_eq!(x.principal_cash(1), BAL - DEPOSIT);
    id
}

fn posting(s: &dyn StateView, id: &B32, pending: bool) {
    let request = [&[0x12, 6][..], id].concat();
    let name = [&[0x1c, 0x2f][..], &person(1), &[1; 32]].concat();
    let link = [&[0x12, 0x18][..], &request].concat();
    let head = pending.then(|| [&[0x12, 0x17, 0, 1][..], &request].concat());
    assert_eq!(s.get(&[0x12, 0x17]).unwrap(), head);
    let expected = pending.then(|| [&[0x1c, 0x2f, 0, 1][..], id].concat());
    assert_eq!(s.get(&name).unwrap(), expected);
    assert_eq!(s.get(&link).unwrap().is_some(), pending);
    assert_eq!(s.get(&request).unwrap().is_some(), pending);
    let expected = if pending { DEPOSIT } else { 0 };
    assert_eq!(held_money::held(s, id, &ids::asset_fake6529()).unwrap(), expected);
    assert_eq!(held_money::held(s, id, &ids::asset_6529()).unwrap(), 0);
}

fn expiry(x: &mut Run, at: u64) {
    let ran = x.queue(at + DAY);
    assert_eq!((ran.ran.len(), ran.work), (1, 80_000));
    assert_eq!(x.queue(at + DAY), Default::default());
}

fn controls(x: &Run, at: u64, id: B32) {
    use chain_exec::items::{run_item_at, ItemCosts};
    use chain_state::queue::Item;
    let env = Env {
        params: &x.p,
        block: Block { height: x.height, time_ms: at + DAY },
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let it = Item { kind: 0x0f54, due_time: at + 60_000, object_ref: id, data: vec![] };
    assert_eq!(ItemCosts::of(&x.p).cost(&it), 80_000);
    let mut test = x.s.fork();
    let original = test.roots();
    run_item_at(&mut test, &it, &env).unwrap();
    assert_eq!(test.roots(), original);
    for bad in [Item { data: vec![1], ..it.clone() }, Item { due_time: at, ..it.clone() }] {
        assert!(matches!(run_item_at(&mut test, &bad, &env), Err(ExecError::Invariant(_))));
        assert_eq!(test.roots(), original);
    }
    for key in [
        keys::currency_switch(),
        vec![0x12, 0x17],
        [&[0x12, 6][..], &id].concat(),
        [&[0x1c, 0x2f][..], &person(1), &[1; 32]].concat(),
        [&[0x12, 0x18, 0x12, 6][..], &id].concat(),
        keys::balance(HolderKind::Escrow, &id, &ids::asset_fake6529()),
    ] {
        let mut test = x.s.fork();
        test.delete(&key).unwrap();
        let before = test.roots();
        assert!(matches!(run_item_at(&mut test, &it, &env), Err(ExecError::Invariant(_))));
        assert_eq!(test.roots(), before);
    }
    let mut partial = x.p.clone();
    partial.rules.held_money = false;
    let env = Env { params: &partial, ..env };
    assert!(matches!(run_item_at(&mut test, &it, &env), Err(ExecError::Unsupported { code: 0x0f54, .. })));
    assert_eq!(test.roots(), original);
}

#[test]
fn queued_posting_expiry_neither_refunds_nor_burns_across_the_switch() {
    let (clock, slot, p) = change();
    let at = clock.slot_start_ms(slot).unwrap();
    let cx = Cx8::bare(&clock, slot);
    let mut roots = Vec::new();
    for expiry_first in [true, false] {
        let mut x = numbered_run(&clock, slot, 1);
        let old = x.cur();
        assert!(x.p.rules.accepts_op(actions::POST, 1));
        assert!(!p.rules.accepts_op(actions::POST, 1));
        let id = post(&mut x, at);
        let fees = x.paid[1] + x.person_paid[1];
        assert!(fees > 0);
        let settled = consensus::slot::switch_at(&mut x.s, &cx, slot, x.height).unwrap().unwrap();
        assert_eq!(settled.burned, fees);
        x.p = p.clone();
        x.height += 1;
        let fresh = supply(&x.s, &x.cur());
        assert_eq!((fresh.issued, fresh.burned), (0, 0));
        let prev = supply(&x.s, &old);
        let payer = money::balance(&x.s, HolderKind::Principal, &person(1), &old).unwrap();
        if expiry_first {
            controls(&x, at, id);
            expiry(&mut x, at);
        }
        assert_eq!(supply(&x.s, &old), prev);
        posting(&x.s, &id, true);
        let step = replay_walk(&mut x, &p, u64::MAX, &[0x12, 0x17], None);
        let costs = p.switch_work(p.is_linear()).unwrap();
        let work = 3 * p.rules.prices().absent() + costs.block() + 8 * costs.share();
        assert_eq!((step.work, step.burned, step.finished), (work, DEPOSIT, false));
        if !expiry_first {
            expiry(&mut x, at);
        }
        posting(&x.s, &id, false);
        assert_eq!(money::balance(&x.s, HolderKind::Principal, &person(1), &old).unwrap(), payer);
        assert_eq!(money::balance(&x.s, HolderKind::Principal, &person(1), &x.cur()).unwrap(), 0);
        assert_eq!(supply(&x.s, &old).burned, prev.burned + DEPOSIT);
        let tail = switch::deletion_in(&mut x.s, u64::MAX, &p).unwrap().unwrap();
        assert!(tail.finished);
        assert_eq!(fees + DEPOSIT + tail.burned, 2 * BAL);
        assert_eq!(supply(&x.s, &old), Asset { burned: prev.issued, ..prev });
        assert_eq!(supply(&x.s, &x.cur()), fresh);
        assert_eq!(switch::deletion_in(&mut x.s, u64::MAX, &p).unwrap(), None);
        roots.push(x.s.roots());
        println!(
            "REQUEST_RETIREMENT|queue_first={expiry_first}|work={work}|burn={DEPOSIT}|root={}",
            hex(&x.s.roots().0)
        );
    }
    assert_eq!(roots[0], roots[1]);
}
