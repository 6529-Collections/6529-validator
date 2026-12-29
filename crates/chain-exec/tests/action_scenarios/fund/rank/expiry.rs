//! LIEN_SALE puts a tagged item in the market queue. Its hard deadline
//! stays fixed even when a late bid extends the public auction.
use super::*;
use chain_exec::{handlers::nft, items::ItemCosts, typed::MakerOrders};
use chain_state::queue::{self, Item, MARKET};

fn registered() -> Run {
    let clock = crate::authority::first_chain_calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    let p = clock.rules_at(slot).unwrap().clone();
    assert_eq!(p.network_id, ids::NETWORK_ID_CHAIN_1);
    assert!(actions::active(&p));
    Run::with_rules(10, p)
}

fn book(x: &Run, id: B32, open: bool) {
    let maker: MakerOrders = typed::get(&x.s, &keys::maker_orders(&addr(1))).unwrap();
    assert_eq!(maker.open, u32::from(open));
    assert_eq!(fund::sale_exists(&x.s, &id).unwrap(), open);
    let catalogue = x.p.network_id == ids::NETWORK_ID_CHAIN_1;
    for (family, exists) in [(0x1721, open && catalogue), (0xe111, open && !catalogue), (0x1c11, false)] {
        let key = keys::KeyBuilder::new(family).b32(&id).build();
        assert_eq!(x.s.get(&key).unwrap().is_some(), exists);
    }
}

fn expire(x: &mut Run, id: B32, end: u64, skipped: u64) -> u64 {
    let due = end + 8 * DAY;
    let bucket = due / DAY;
    let edge = (bucket + 1) * DAY;
    let slot = u64::from(x.p.slot_ms);
    let item = Item { kind: 0x0f88, due_time: due, object_ref: id, data: vec![1] };
    assert_eq!(queue::head(&x.s, MARKET).unwrap().pending, 1);
    assert_eq!(queue::item(&x.s, MARKET, bucket, 0).unwrap(), item);
    let charge = if x.p.network_id == ids::NETWORK_ID_CHAIN_1 { 31_000 } else { 100_000 };
    assert_eq!(ItemCosts::of(&x.p).cost(&item), charge);
    let fees = (x.paid, x.person_paid);
    // Dispatch follows the end of the UTC bucket, even with a bid and
    // auction already closed by a separately signed transaction.
    for t in [due - slot, due, edge - slot] {
        assert_eq!(x.replay_due(t, true), Default::default());
        assert_eq!(queue::head(&x.s, MARKET).unwrap().pending, 1);
        assert_eq!(queue::item(&x.s, MARKET, bucket, 0).unwrap(), item);
    }
    let now = edge + skipped * DAY;
    let done = x.replay_due(now, true);
    assert_eq!(done.ran, [(bucket, 0)]);
    assert_eq!(done.work, charge);
    assert_eq!(queue::head(&x.s, MARKET).unwrap().pending, 0);
    let roots = x.s.roots();
    assert_eq!(x.replay_due(now + DAY, true), Default::default());
    assert_eq!(x.s.roots(), roots);
    assert_eq!((x.paid, x.person_paid), fees);
    println!("LIEN_EXPIRY|0F88|01|{due}|{now}|{charge}|{}|{}", chain_tx::hash::hex(&id), chain_tx::hash::hex(&roots.0));
    now
}

fn with_bids(mut x: Run, settled: bool, skipped: u64) -> (B32, B32) {
    let lien = loan(&mut x);
    let id = ids::object_id(&x.pay(1, 0x188e, sale(ZERO32, 1300)), 0, 0x1721);
    let bid = |n| S(vec![b(id), N(n), fee()]);
    x.pay(3, 0x1423, bid(1400));
    let end = T + DAY;
    x.now = end - u64::from(x.p.slot_ms);
    x.pay(4, 0x1423, bid(1500));
    book(&x, id, true);
    assert_eq!((x.cash(3), x.cash(4)), (BAL, BAL - 1500));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 1500);
    if settled {
        x.now = end;
        x.attempt(5, 0x1424, S(vec![b(id)]), 0x3437);
        x.now += 600_000;
        x.pay(5, 0x1424, S(vec![b(id)]));
        book(&x, id, false);
        assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    }
    let mut expected = x.unit(W, 1);
    let at = expire(&mut x, id, end, skipped);
    let roots = x.s.roots();
    book(&x, id, false);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    if settled {
        assert_eq!((expected.holder, expected.flags & 8, expected.lock_ref), (addr(4), 0, ZERO32));
        assert_eq!((x.cash(3), x.cash(4), x.cash(5)), (BAL, BAL - 1500, BAL + 150));
        assert_eq!((x.principal_cash(1), x.principal_cash(2)), (BAL + 250, BAL + 100));
        assert_eq!(fund::lien_opened(&x.s, &lien).unwrap(), 0);
    } else {
        expected.history_root = nft::event_root(&expected.history_root, 158, at, &ZERO32, &ZERO32, &id, 5, 0);
        assert_eq!((expected.holder, expected.flags & 8, expected.lock_ref), (addr(1), 8, lien));
        assert_eq!((x.cash(3), x.cash(4), x.cash(5)), (BAL, BAL, BAL));
        assert_eq!((x.principal_cash(1), x.principal_cash(2)), (BAL, BAL - 1000));
        assert_eq!(fund::lien_opened(&x.s, &lien).unwrap(), T);
    }
    assert_eq!(x.unit(W, 1), expected);
    x.attempt(5, 0x1424, S(vec![b(id)]), 0x1002);
    assert_eq!(x.unit(W, 1), expected);
    if !settled {
        x.pay(1, 0x1454, S(vec![b(lien), N(2), N(1100), N(0)]));
        assert_eq!(x.unit(W, 1).lock_ref, ZERO32);
        // Curing the debt reserves a repayment. The lender must still
        // claim it to a wallet, independently of the bid refund.
        assert_eq!((x.principal_cash(1), x.principal_cash(2)), (BAL - 1100, BAL - 1000));
        assert_eq!(x.cash(2), BAL);
        crate::fund::carry::payment(&mut x, lien, 5, 1, 2);
        assert_eq!(x.cash(2), BAL + 1100);
    }
    crate::fund::carry::payment(&mut x, lien, 3, 0, 1);
    assert_eq!(x.cash(1), BAL + 1000);
    roots
}

#[test]
fn overdue_bid_refunds_once_and_keeps_the_original_loan() {
    let first = with_bids(registered(), false, 0);
    let later = with_bids(registered(), false, 4);
    // The history records the actual time the bid was refunded.
    assert_ne!(first, later);
}

#[test]
fn settled_sale_keeps_the_buyer_and_all_payouts_when_the_timer_runs() {
    let first = with_bids(registered(), true, 0);
    let later = with_bids(registered(), true, 4);
    assert_eq!(first, later);
}

#[test]
fn the_original_test_clock_keeps_its_book_and_timer_price() {
    with_bids(Run::new(), false, 3);
    with_bids(Run::new(), true, 3);
}

#[test]
fn a_skipped_bidless_sale_dates_the_take_window_from_actual_queue_service() {
    let mut x = registered();
    let (senior, junior) = senior_and_junior(&mut x);
    x.now = T + 30 * DAY;
    settle(&mut x, 3, junior, 3, 0, 0, 0);
    x.now += 10 * DAY;
    let end = x.now + 10 * DAY;
    let id = ids::object_id(&x.pay(3, 0x188e, sale(junior, 2444)), 0, 0x1721);
    let mut expected = x.unit(W, 1);
    book(&x, id, true);
    let at = expire(&mut x, id, end, 4);
    assert!(at > end + 10 * DAY);
    book(&x, id, false);
    expected.history_root = nft::event_root(&expected.history_root, 158, at, &ZERO32, &ZERO32, &id, 7, 0);
    assert_eq!(x.unit(W, 1), expected);
    assert_eq!(fund::lien_ranks(&x.s, &expected).unwrap(), [senior, junior]);
    assert_eq!((x.principal_cash(2), x.principal_cash(3)), (BAL - 1000, BAL - 1000));
    settle(&mut x, 3, junior, 4, 1100, 200, 0);
    assert_eq!(x.unit(W, 1).holder, addr(3));
    assert_eq!((x.principal_cash(2), x.principal_cash(3), x.cash(5)), (BAL + 100, BAL - 2300, BAL + 200));
    settle(&mut x, 3, junior, 4, 1100, 200, 0x1002);
}
