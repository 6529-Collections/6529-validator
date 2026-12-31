//! Pending transfers retain a sender. A collective issue never gives
//! ownership to the signer who happened to submit the approvals.
use super::cross::{accept, at_work, trial};
use super::*;
use chain_exec::typed::{Receipt, ReceiptCount};
use chain_tx::beyond::authority as wire;

fn pending(x: &Run, id: B32) -> Receipt {
    typed::get(&x.s, &keys::receipt(&id)).unwrap()
}
fn accept_receipt(x: &mut Run, i: u8, id: B32, want: u16) {
    x.request(i, ZERO32, (0x1413, 1), S(vec![b(id), N(0)]), want);
}
fn read(x: &Run, w: B32, n: u64) -> Unit {
    typed::get(&x.s, &keys::unit(&w, 2, n)).unwrap()
}
#[test]
fn a_stopped_transfer_returns_before_court_delivery_and_is_not_returned_twice() {
    let mut x = draft();
    let cur = x.cur();
    let unseen = wallet(11).address();
    money::credit_unbound(&mut x.s, &unseen, &cur, BAL, x.height - 1).unwrap();
    assert!(!money::proven(&x.s, &unseen).unwrap());
    open(&mut x, 0, 0);
    let op = no::NftTransfer {
        work_id: W,
        class_index: 2,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(11),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    };
    let tx = x.request(3, ZERO32, (0x1409, 1), S(op.to_fields()), 0);
    let id = ids::receipt_id(&tx, 1);
    let r = pending(&x, id);
    assert_eq!((r.origin, r.sender, r.recipient), (Receipt::TRANSFER, addr(3), addr(11)));
    x.pay(2, 0x1844, recover(numbered(1), 4));
    accept_receipt(&mut x, 11, id, 0x3842);
    assert_eq!(unit(&x, 1).status, Unit::PENDING);
    x.now += 100;
    x.pay(4, 0x1845, take(1, 1, vec![]));
    assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
    assert_eq!(unit(&x, 1).holder, addr(4));
    accept_receipt(&mut x, 11, id, 0x1002);
    let history = unit(&x, 1).history_root;
    x.queue((r.expires_ms / DAY + 1) * DAY);
    assert_eq!((unit(&x, 1).holder, unit(&x, 1).history_root), (addr(4), history));
}

fn collective(x: &mut Run, w: B32, set: B32, to: u8) -> (B32, B32) {
    let body = |entries| {
        S(vec![
            b(w),
            N(2),
            L(vec![S(vec![N(2), b(addr(to)), N(1)])]),
            N(0),
            N(0),
            N(0),
            S(vec![N(2), N(0), z(), N(to.into()), N((T + DAY).into()), L(entries)]),
        ])
    };
    let act = wire::act_hash(&w, 0x1408, 2, 1, &body(vec![]), 7).unwrap();
    let sigs = crate::authority::approvals(set, w, &act, T + DAY, &[(0, 2), (1, 3)]);
    let tx = x.request(6, person(6), (0x1408, 2), body(sigs), 0);
    let id = ids::receipt_id(&tx, 1);
    assert_eq!(pending(x, id).origin, Receipt::MINT_AUTH);
    (id, act)
}

fn collective_work() -> (Run, B32, B32) {
    let mut x = Run::new();
    let set = crate::authority::set(&mut x);
    let w = trial(&mut x, false, ZERO32, set);
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, hash), 0);
    (x, w, set)
}

#[test]
fn first_issue_stops_prevent_acceptance_but_never_give_the_submitter_a_unit() {
    let (mut x, w, set) = collective_work();
    let (declined, _) = collective(&mut x, w, set, 4);
    let (accepted, _) = collective(&mut x, w, set, 5);
    let (expired, _) = collective(&mut x, w, set, 7);
    let end = (pending(&x, expired).expires_ms / DAY + 1) * DAY;
    let target = |n| S(vec![N(2), N(n), b(person(6)), N(1)]);
    x.pay(2, 0x1842, at_work(w, stop(200, vec![target(1), target(2), target(3)])));
    x.pay(1, 0x184a, at_work(w, stop(400, vec![target(2)])));
    accept_receipt(&mut x, 5, accepted, 0x3842);
    x.attempt(2, 0x1844, at_work(w, recover(target(3), 4)), 0x3848);
    assert_eq!((read(&x, w, 3).holder, read(&x, w, 3).lock_ref), (ZERO32, expired));
    x.request(4, ZERO32, (0x1414, 1), S(vec![L(vec![b(declined)])]), 0);
    assert_eq!(read(&x, w, 1).status, Unit::BURNED);
    x.now += 200;
    accept_receipt(&mut x, 5, accepted, 0x3842);
    x.now += 200;
    accept_receipt(&mut x, 5, accepted, 0);
    let delivered = read(&x, w, 2);
    assert_eq!(delivered.holder, addr(5));
    assert_eq!(delivered.flags & ((1 << 5) | (1 << 6)), 0);
    x.queue(end - 1);
    assert_eq!(read(&x, w, 3).status, Unit::PENDING);
    x.queue(end);
    assert_eq!(read(&x, w, 3).status, Unit::BURNED);
    let c = typed::get::<NftClass, _>(&x.s, &keys::nft_class(&w, 2)).unwrap();
    assert_eq!((c.pending_qty, c.burned, c.minted), (0, 2, 3));
    assert!(!records::exists(&x.s, &keys::holding(&w, 2, &addr(6))).unwrap());
}

#[test]
fn the_court_can_recover_a_collective_issue_once_the_recipient_has_accepted() {
    let (mut x, w, set) = collective_work();
    let (id, act) = collective(&mut x, w, set, 5);
    let spent = chain_exec::handlers::beyond::authority::spent_key(&w, &act);
    let approval = x.s.get(&spent).unwrap().unwrap();
    let receipt = x.s.get(&keys::receipt(&id)).unwrap().unwrap();
    let target = S(vec![N(2), N(1), z(), N(1)]);
    x.pay(2, 0x1842, at_work(w, stop(500, vec![target.clone()])));
    accept_receipt(&mut x, 5, id, 0x3842);

    // This first receipt has no prior holder. Neither order can turn the
    // submitter into an owner or undo the approvals used to issue the unit.
    let unit = read(&x, w, 1);
    assert_eq!((unit.status, unit.holder, unit.lock_ref), (Unit::PENDING, ZERO32, id));
    let sender = typed::get::<Holding, _>(&x.s, &keys::holding(&w, 2, &addr(6))).unwrap();
    assert_eq!((sender.quantity, sender.open_receipts), (0, 1));
    let state = |x: &Run| {
        [
            keys::work(&w),
            keys::nft_class(&w, 2),
            keys::unit(&w, 2, 1),
            keys::holding(&w, 2, &addr(6)),
            keys::receipt_count(ReceiptCount::SENDER, &addr(6)),
            keys::receipt_count(ReceiptCount::RECIPIENT, &addr(5)),
            rr::subject_key(rr::UNIT_STOP, &w, 2, 1),
        ]
        .map(|k| x.s.get(&k).unwrap().unwrap())
    };
    let balances = |x: &Run| [1, 2, 3, 4, 5, 6].map(|i| (x.cash(i), x.principal_cash(i)));
    let before = state(&x);
    let funds = balances(&x);
    for (who, code, body) in
        [(2, 0x1844, recover(target.clone(), 4)), (1, 0x1849, revoke(vec![target.clone()], vec![]))]
    {
        let fees = x.person_paid[usize::from(who)];
        x.attempt(who, code, at_work(w, body), 0x3848);
        assert!(x.person_paid[usize::from(who)] > fees);
        assert_eq!(balances(&x), funds);
        assert_eq!(state(&x), before);
        assert_eq!(x.s.get(&spent).unwrap().unwrap(), approval);
        assert_eq!(x.s.get(&keys::receipt(&id)).unwrap().unwrap(), receipt);
        for i in [4, 5] {
            assert!(!records::exists(&x.s, &keys::holding(&w, 2, &addr(i))).unwrap());
        }
    }
    x.now += 1;
    x.pay(2, 0x1843, at_work(w, lift(vec![target.clone()], 1)));
    accept_receipt(&mut x, 5, id, 0);
    assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
    let held = read(&x, w, 1);
    assert_eq!((held.status, held.holder), (Unit::HELD, addr(5)));
    assert!(!records::exists(&x.s, &keys::holding(&w, 2, &addr(6))).unwrap());
    x.attempt(2, 0x1844, at_work(w, recover(target.clone(), 5)), 0x3408);
    x.pay(2, 0x1844, at_work(w, recover(target.clone(), 4)));
    x.now += 100;
    x.pay(4, 0x1845, at_work(w, take(1, 1, vec![])));
    assert_eq!(read(&x, w, 1).holder, addr(4));
    assert!(!records::exists(&x.s, &keys::holding(&w, 2, &addr(5))).unwrap());
    assert_eq!(typed::get::<Holding, _>(&x.s, &keys::holding(&w, 2, &addr(4))).unwrap().quantity, 1);
    x.pay(1, 0x1849, at_work(w, revoke(vec![target], vec![])));
    assert_eq!(read(&x, w, 1).status, Unit::BURNED);
    let c = typed::get::<NftClass, _>(&x.s, &keys::nft_class(&w, 2)).unwrap();
    assert_eq!((c.pending_qty, c.minted, c.burned), (0, 1, 1));
    assert_eq!(balances(&x), funds);
    assert_eq!(x.s.get(&spent).unwrap().unwrap(), approval);
    assert!(!records::exists(&x.s, &keys::holding(&w, 2, &addr(4))).unwrap());
}
