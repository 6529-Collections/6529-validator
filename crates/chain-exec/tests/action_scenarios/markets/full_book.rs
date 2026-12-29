//! Each pair of full signed batches differs by one anchored child or
//! one gate. Both fit at admission. A new buyer pays for a nonce record.
use super::*;
use crate::court::{numbered_vault, place};
use chain_exec::handlers::beyond::court::anchored_count;

struct Lot {
    work: B32,
    serial: u64,
    order: B32,
}

fn offered(x: &mut Run, work: B32, serial: u64, children: std::ops::RangeInclusive<u128>) -> Lot {
    for child in children {
        x.pay(3, 0x1447, place(work, serial.into(), child));
    }
    Lot { work, serial, order: list_in(x, work, serial, 1, 0) }
}

fn buy(x: &mut Run, buyer: u8, lots: &[Lot], descendants: u64, want: u16) {
    let mut count = 0;
    let mut rows = vec![];
    for lot in lots {
        count += anchored_count(&x.s, &lot.work, 2, lot.serial).unwrap();
        let fill = mo::OrderFill { order_ref: lot.order, quantity: 1, limit: 100, ..Default::default() };
        rows.push(S(fill.to_fields()));
    }
    assert_eq!(count, descendants);
    let cost = lots.len() as u128 * 100;
    let limit = if want == chain_tx::codes::FILL_LIMIT { cost - 1 } else { cost };
    let body = S(vec![N(1), L(rows), N(limit)]);
    let tx = x.signed_request(buyer, person(buyer), (0x1421, 1), body.clone());
    let op = Op::from_value(0x1421, &tx.body).unwrap();
    let bound = chain_tx::work::admission_bound(&op, &tx.signatures, &x.p.rules, false).unwrap();
    assert!(bound <= tx.header.max_work);
    println!("STORED|{}|{count}|{bound}|{}", lots.len(), tx.header.max_work);
    let before = x.cash(buyer);
    x.request(buyer, person(buyer), (0x1421, 1), body, want);
    let cleared = clear(x);
    if want == 0 {
        assert_eq!(cleared.len(), lots.len());
        assert!(cleared.iter().all(|f| f.price == 100 && f.units == 1));
        assert_eq!(x.cash(buyer), before - cost);
    } else {
        assert!(cleared.is_empty());
        assert_eq!(x.cash(buyer), before);
    }
    for lot in lots {
        let unit = typed::get::<Unit, _>(&x.s, &keys::unit(&lot.work, 2, lot.serial)).unwrap();
        let delivery = if want == 0 { (addr(buyer), ZERO32) } else { (addr(3), lot.order) };
        assert_eq!((unit.holder, unit.lock_ref), delivery);
    }
}

fn copy_market(x: &Run) -> Run {
    let branch = Run {
        s: x.s.copy_full(),
        now: x.now,
        height: x.height,
        paid: x.paid,
        person_paid: x.person_paid,
        ..Run::new()
    };
    assert_eq!(branch.s.roots(), x.s.roots());
    branch
}

fn measured_batch(gate: bool, children: u64) -> u64 {
    use chain_tx::codes::{self, Reject};
    let mut x = Run::new();
    x.funded_day();
    let first = numbered_vault(&mut x, 1, false);
    let second = crate::court::gated_market(&mut x, gate, children.into());
    assert_eq!(anchored_count(&x.s, &second, 2, 1).unwrap(), children);
    let mut fills = vec![];
    for w in [first, second] {
        let order_ref = list_in(&mut x, w, 1, 1, 0);
        let f = mo::OrderFill { order_ref, quantity: 1, limit: 100, ..Default::default() };
        fills.push(S(f.to_fields()));
    }
    // A preceding successful fill must also unwind on exhaustion, even
    // with BEST_EFFORT. Use one signed ceiling and identical pre-state.
    let batch = S(vec![N(2), L(fills), N(200)]);
    let pair = (0x1421, 1);
    let t = x.signed_request(5, person(5), pair, batch.clone());
    let r = &x.p.rules;
    let block = Block { height: x.height, time_ms: x.now };
    let env = Env { params: &x.p, block, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
    let pricing = x.pricing();
    let fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&x.s, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let (a, s) = tx::admit_signed_at(&x.s, &t.encode().unwrap(), r, &block, &Native).unwrap();
    let step = FeeStep::new(&fees, s.fee_allowance, r)
        .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
    let TxOutcome::Executed(out) = tx::execute_charged(&x.s, &env, &a, &s.cosigners, &step).unwrap() else {
        unreachable!()
    };
    assert_eq!(out.code, 0);
    let used = out.ru_used;
    let op = Op::from_value(pair.0, &batch).unwrap();
    let bound = chain_tx::work::admission_bound(&op, &t.signatures, r, false).unwrap();
    assert!(used > bound);
    println!("GATE|{gate}|{children}|{bound}|{used}");
    let mut short = copy_market(&x);
    short.request_using(5, person(5), pair, batch.clone(), Expected::Exhausted(used - 1), None);
    assert!(clear(&mut short).is_empty());
    assert_eq!(short.cash(5), BAL);
    for w in [first, second] {
        let u = typed::get::<Unit, _>(&short.s, &keys::unit(&w, 2, 1)).unwrap();
        assert_eq!(u.holder, addr(3));
        assert_ne!(u.lock_ref, ZERO32);
    }
    let exact = x.signed_with_work(5, person(5), pair, batch, used);
    x.submit_signed(5, exact, Some(0), None, Reject::header(codes::NONCE, 7));
    assert_eq!(clear(&mut x).len(), 2);
    assert_eq!(x.cash(5), BAL - 200);
    for w in [first, second] {
        let u = typed::get::<Unit, _>(&x.s, &keys::unit(&w, 2, 1)).unwrap();
        assert_eq!((u.holder, u.lock_ref), (addr(5), ZERO32));
    }
    used
}

#[test]
fn gated_batch_pays_for_the_recipient_and_every_child() {
    let plain = measured_batch(false, 0);
    let gated = measured_batch(true, 0);
    assert_eq!(gated, plain + 69_000);
    assert_eq!(measured_batch(true, 32), gated + 32 * 3_000);
}

#[test]
fn the_seventh_gate_in_a_full_batch_leaves_every_listing_available() {
    let mut x = Run::new();
    x.funded_day();
    let mut lots = vec![];
    for _ in 0..7 {
        let work = crate::court::gated_market(&mut x, true, 0);
        lots.push(Lot { work, serial: 1, order: list_in(&mut x, work, 1, 1, 0) });
    }
    let work = numbered_vault(&mut x, 10, false);
    for serial in 1..=10 {
        lots.push(Lot { work, serial, order: list_in(&mut x, work, serial, 1, 0) });
    }
    // Same buyer, signed ceiling and number of entries. Six list checks
    // cost 414,000 RU. Seven cost 483,000 RU, above the remaining work.
    buy(&mut copy_market(&x), 5, &lots[1..], 0, 0);
    buy(&mut x, 5, &lots[..16], 0, chain_tx::codes::WORK_EXHAUSTED);
    buy(&mut x, 5, &lots[..8], 0, 0);
    buy(&mut x, 5, &lots[8..16], 0, 0);
    assert_eq!(x.cash(5), BAL - 1_600);
}

#[test]
fn a_full_book_that_runs_out_of_work_clears_in_two_smaller_batches() {
    let mut x = Run::new();
    let mut lots = vec![];
    for _ in 0..4 {
        let w = numbered_vault(&mut x, 33, false);
        lots.push(offered(&mut x, w, 1, 2..=33));
    }
    let w = numbered_vault(&mut x, 42, false);
    let smaller = offered(&mut x, w, 1, 3..=16);
    let larger = offered(&mut x, w, 2, 17..=31);
    lots.push(smaller);
    for serial in 32..=42 {
        let order = list_in(&mut x, w, serial, 1, 0);
        lots.push(Lot { work: w, serial, order });
    }
    assert_eq!(lots.len(), 16);

    // Each buyer pays for its first nonce. The extra child costs
    // another 3,000 RU, more than the first buyer had left.
    buy(&mut copy_market(&x), 5, &lots, 142, 0);
    lots[4] = larger;
    buy(&mut x, 4, &lots, 143, chain_tx::codes::WORK_EXHAUSTED);

    // Buyer 4 has now paid for its nonce. Give buyer 6 the same start
    // through a signed request whose payment limit falls one unit short.
    let w = numbered_vault(&mut x, 35, false);
    lots[4] = offered(&mut x, w, 1, 3..=18);
    let last = offered(&mut x, w, 2, 19..=35);
    let mut branch = copy_market(&x);
    buy(&mut branch, 6, &lots[5..6], 0, chain_tx::codes::FILL_LIMIT);
    buy(&mut branch, 6, &lots, 144, 0);
    lots[4] = last;
    buy(&mut x, 4, &lots, 145, chain_tx::codes::WORK_EXHAUSTED);

    // A charged exhaustion leaves every listing ready for another try.
    let (left, right) = lots.split_at(8);
    buy(&mut x, 4, left, 145, 0);
    buy(&mut x, 4, right, 0, 0);
    assert_eq!(x.cash(4), BAL - 1_600);
}
