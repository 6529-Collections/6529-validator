//! A mixed lot pays both work splits. Each extra pays a different
//! fallback split. Every recipient has proved its address but has no
//! number or balance at the start of the sale.
use super::*;
use chain_exec::numbers;
use chain_tx::codes;

#[path = "tariff/replay.rs"]
mod replay;

const SELL: u8 = 1;
const BUY: u8 = 2;
const PRICE: u128 = 100_000;
const GIFT: u128 = 10_000;

fn first_chain(n: u8) -> Run {
    let clock = crate::authority::first_chain_calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    let mut x = Run::with_rules(n, clock.rules_at(slot).unwrap().clone());
    x.height = slot;
    x
}

fn minimum(x: &mut Run, actor: u8, pair: (u16, u16), body: &Value) -> u64 {
    let t = x.signed_request(actor, ZERO32, pair, body.clone());
    let block = Block { height: x.height, time_ms: x.now };
    let r = &x.p.rules;
    let (a, _) = tx::admit_signed_at(&x.s, &t.encode().unwrap(), r, &block, &Native).unwrap();
    let reads = tx::stored_for_admission(&x.s, &a.op, &ZERO32).unwrap();
    let bound = chain_tx::work::admission_bound_for_header(&a.op, &t.signatures, r, false, &reads, &t.header).unwrap();
    assert!(bound <= r.max_tx_work);
    println!("MARKET_BOUND|{:04X}|{}|{bound}", pair.0, pair.1);
    let retry = codes::Reject::header(codes::NONCE, 7);
    let short = x.signed_with_work(actor, ZERO32, pair, body.clone(), bound - 1);
    x.submit_signed(actor, short, Expected::Uncharged(codes::Reject::header(codes::WORK_EXHAUSTED, 14)), None, retry);
    bound
}

fn exact(x: &mut Run, actor: u8, op: u16, body: Value) -> B32 {
    let pair = (op, 1);
    let bound = minimum(x, actor, pair, &body);
    let retry = codes::Reject::header(codes::NONCE, 7);
    let t = x.signed_with_work(actor, ZERO32, pair, body, bound);
    x.submit_signed(actor, t, Some(0), None, retry)
}

fn split(x: &mut Run, w: B32, kind: u8, group: u8, count: u8, expected: &mut Vec<(B32, u128)>) {
    let mut shares = Vec::new();
    let n = u16::from(count);
    for i in 0..count {
        let mut a = [group; 20];
        a[19] = i;
        let recipient = address_word(&a);
        let bps = 10_000 / n + if i == 0 { 10_000 % n } else { 0 };
        records::write(&mut x.s, &keys::receivable(&a), vec![]).unwrap();
        shares.push(no::Share { recipient_kind: no::recipient::ADDRESS, recipient, bps });
        let gross = if kind == no::split::PRIMARY { PRICE } else { GIFT };
        expected.push((recipient, gross * u128::from(bps) / 10_000));
    }
    typed::put(&mut x.s, &keys::split(&w, kind), &Split { shares }).unwrap();
}

fn proceeds(x: &Run, expected: &[(B32, u128)], paid: bool) {
    for (p, amount) in expected {
        let balance = money::balance(&x.s, HolderKind::Address, p, &x.cur()).unwrap();
        let number = numbers::number_of(&x.s, numbers::kind::ADDRESS, &ZERO32, p).unwrap();
        assert_eq!(balance, if paid { *amount } else { 0 });
        assert_eq!(number.is_some(), paid);
    }
}

fn wide(version: u16, stored: bool) {
    let mut x = first_chain(5);
    let n = if stored { 32 } else { x.p.rules.max_split_recipients };
    let mut expected = Vec::new();
    let tag = x.create_lot(W, SELL, 2);
    let mut h = x.holding(W, SELL);
    h.primary_qty = 1;
    typed::put(&mut x.s, &keys::holding(&W, 1, &addr(SELL)), &h).unwrap();
    split(&mut x, W, no::split::PRIMARY, 1, n, &mut expected);
    split(&mut x, W, no::split::RESALE, 2, n, &mut expected);
    let mut digest = Abi::tagged("6529.NftLotBind.v1").bytes32(&tag);
    let mut extras = Vec::new();
    for i in 0..8u8 {
        let w = [50 + i; 32];
        digest = digest.bytes32(&x.create_lot(w, BUY, 1));
        let k = keys::nft_class(&w, 1);
        let mut c = typed::get::<NftClass, _>(&x.s, &k).unwrap();
        c.resale = Resale::default();
        c.gift_rule = no::gift::FALLBACK;
        c.gift_fee = GIFT;
        typed::put(&mut x.s, &k, &c).unwrap();
        split(&mut x, w, no::split::RESALE, i + 3, n, &mut expected);
        extras.push(S(vec![b(w), N(1), N(0), N(1), N(0)]));
    }
    let offer = S(vec![
        N(1),
        b(W),
        N(1),
        L(vec![]),
        N(2),
        N(PRICE),
        b(x.cur()),
        L(extras),
        N((T + 900_000).into()),
        z(),
        fee(),
        b(digest.hash()),
        N(0),
    ]);
    let id = ids::object_id(&exact(&mut x, SELL, 0x142b, offer), 0, 0x1727);
    assert_eq!(x.holding(W, SELL).locked, 2);
    let mut fields = vec![b(id), L(vec![]), L(vec![]), L(vec![]), N(2 * PRICE), fee()];
    if version == 2 {
        fields.push(N(0));
    }
    let take = S(fields);
    x.now += 1;
    let pair = (0x142c, version);
    let bound = minimum(&mut x, BUY, pair, &take);
    let maximum = x.p.rules.max_tx_work;
    assert!(bound < maximum);
    let locked = x.holding(W, SELL);
    let reserve = held_money::held(&x.s, &id, &x.cur()).unwrap();
    let counter = numbers::next(&x.s, numbers::kind::ADDRESS, &ZERO32).unwrap();
    println!("BASKET|{version}|{n}|{bound}|{maximum}");
    let limit = if stored { maximum } else { bound };
    x.request_using(BUY, ZERO32, pair, take.clone(), Expected::Exhausted(limit), None);
    assert_eq!(x.holding(W, SELL), locked);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), reserve);
    assert_eq!(numbers::next(&x.s, numbers::kind::ADDRESS, &ZERO32).unwrap(), counter);
    assert_eq!(x.cash(BUY), BAL);
    proceeds(&x, &expected, false);
    for i in 0..8u8 {
        assert_eq!(x.holding([50 + i; 32], BUY).quantity, 1);
    }
    if !stored {
        x.request(BUY, ZERO32, pair, take, 0);
        assert_eq!(x.cash(BUY), BAL - 2 * PRICE);
        assert_eq!(x.cash(SELL), BAL + PRICE - 9 * GIFT);
        proceeds(&x, &expected, true);
        assert_eq!(x.holding(W, BUY).quantity, 2);
        for i in 0..8u8 {
            assert_eq!(x.holding([50 + i; 32], SELL).quantity, 1);
        }
    }
}

#[test]
fn every_enabled_share_is_payable_and_a_short_fill_keeps_the_entire_offer() {
    wide(1, false);
    wide(2, false);
}

#[test]
fn ten_stored_splits_at_the_codec_limit_cannot_exceed_the_transaction_ceiling() {
    wide(2, true);
}

#[test]
fn expiry_fits_and_charges_the_same_work_even_after_early_settlement() {
    use chain_exec::items::{run_market_queue, ItemCosts};
    use chain_state::queue::{self, Item};

    let clock = crate::authority::first_chain_calendar();
    let active = Params::new(clock.rules_at(clock.entries().last().unwrap().activation_slot).unwrap().clone());
    let trial = Run::new();
    let mut s = State::new();
    let mut total = 0;
    let due_time = T + DAY;
    for (kind, data, price) in [
        (0x0f88, vec![], 7_000),
        (0x0f88, vec![1], 31_000),
        (0x0f89, vec![], 7_000),
        (0x0f8b, vec![], 5_500),
        (0x0f8c, addr(2).to_vec(), 6_500),
        (0x0f8d, vec![0], 7_000),
        (0x0f8d, vec![8], 18_500),
        (0x0f8d, vec![16], 30_500),
        (0x0f8e, vec![], 7_000),
    ] {
        let it = Item { kind, due_time, object_ref: W, data };
        assert_eq!(ItemCosts::of(&active).cost(&it), price);
        assert_eq!(ItemCosts::of(&trial.p).cost(&it), 100_000);
        queue::add(&mut s, queue::MARKET, T, it).unwrap();
        total += price;
    }
    let env = Env {
        params: &active,
        block: Block { height: 5, time_ms: due_time + DAY },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let mut short = s.fork();
    let before = run_market_queue(&mut short, &env, 12, total - 1).unwrap();
    assert_eq!((before.ran.len(), before.work), (8, total - 7_000));
    let after = run_market_queue(&mut short, &env, 12, 7_000).unwrap();
    assert_eq!((after.ran.len(), after.work), (1, 7_000));
    let exact = run_market_queue(&mut s, &env, 12, total).unwrap();
    assert_eq!((exact.ran.len(), exact.work), (9, total));
    assert_eq!(s.roots(), short.roots());
}

#[test]
fn the_signed_form_prices_its_queue_and_includes_dynamic_checks() {
    use chain_tx::{
        ops::Op,
        work::{admission_op_work, base_op_work_in, handler_bound_bytes_under, market::catalogue, operation_base},
    };
    let clock = crate::authority::first_chain_calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    let prior = clock.rules_at(slot - 1).unwrap();
    let live = clock.rules_at(slot).unwrap();
    let preview = Run::new();
    let read = live.prices().read();
    let absent = live.prices().absent();
    let count = |n| L(vec![N(1); n]);
    let decode = |code, v| Op::from_value(code, &S(v)).unwrap();
    let mut lot = vec![N(1); 13];
    lot[3] = count(16);
    lot[7] = count(8);
    let floor = |code, args, fixed, dynamic, bytes| {
        let op = decode(code, args);
        assert_eq!(base_op_work_in(code, prior), None, "{code:04x} before release");
        assert_eq!(operation_base(&op, &preview.p.rules), chain_tx::market_ext::op_work(code));
        assert_eq!(base_op_work_in(code, live), Some(fixed));
        assert_eq!(operation_base(&op, live), Some(fixed));
        assert_eq!(admission_op_work(&op, live), Some(fixed + dynamic), "{code:04x} opWork");
        assert_eq!(handler_bound_bytes_under(&op, live), bytes, "{code:04x} bytes");
    };
    floor(0x1422, vec![N(1); 12], 149_700, 31_200 + read + absent.max(500), 1_318);
    floor(0x1423, vec![N(1); 3], 80_000, 85_000 + 3 * read, 1_024);
    floor(0x1424, vec![N(1)], 400_000, 128_200 + read, 32_768);
    floor(0x1425, vec![N(1); 6], 171_200, 19_000, 4_096);
    floor(0x1426, vec![N(1), N(1), count(16)], 2_000_000, 227_200 + read, 70_483);
    floor(0x1428, vec![N(1); 3], 153_200, 16_000, 2_048);
    floor(0x1429, vec![N(1); 5], 120_000, 83_000 + 2 * read, 2_048);
    floor(0x142a, vec![N(1), count(16)], 900_000, 224_200 + read, 40_960);
    floor(0x142b, lot.clone(), 521_200, 648_000, 4_096);
    floor(0x142c, vec![N(1); 6], 1_000_000, 694_800 + 9 * read, 155_466);
    floor(0x142d, vec![N(1); 10], 153_200, 83_000 + read, 2_048);
    floor(0x142e, vec![N(1); 4], 250_000, 186_400 + 2 * read, 32_768);
    floor(0x142f, vec![count(16)], 800_000, 0, 8_192);

    let sealed = decode(0x1422, vec![N(3); 12]);
    assert_eq!(operation_base(&sealed, live), Some(119_700));
    lot[0] = N(2);
    assert_eq!(operation_base(&decode(0x142b, lot), live), Some(357_200));
    for n in 1..=16 {
        let bids = decode(0x1426, vec![N(1), N(1), count(n)]);
        let close = decode(0x142a, vec![N(1), count(n)]);
        let n = n as u64;
        assert_eq!(admission_op_work(&bids, live), Some(2_019_200 + read + 13_000 * n));
        assert_eq!(admission_op_work(&close, live), Some(1_028_200 + read + 6_000 * n));
    }
    assert_eq!(catalogue::expiry(0x0f8d, &[17]), None);
    assert_eq!(catalogue::expiry(0x0f8c, &[0; 31]), None);
    assert_eq!(catalogue::expiry(0x0f88, &[0]), None);
    assert_eq!(catalogue::expiry(0x0f8a, &[]), None);
}

#[test]
fn a_stored_larger_split_prices_both_sides_of_a_guarded_fill_before_clearing() {
    use chain_exec::typed::Lot;
    use chain_tx::{market_ops as mo, ops::Op, work};
    let mut x = first_chain(5);
    let tag = x.create_lot(W, SELL, 2);
    let k = keys::nft_class(&W, 1);
    let mut c = typed::get::<NftClass, _>(&x.s, &k).unwrap();
    c.resale.base = no::resale_base::NEW_HIGH;
    typed::put(&mut x.s, &k, &c).unwrap();
    let mut h = x.holding(W, SELL);
    h.primary_qty = 1;
    h.lots = vec![Lot { quantity: 2, high: 0 }];
    typed::put(&mut x.s, &keys::holding(&W, 1, &addr(SELL)), &h).unwrap();
    let mut expected = Vec::new();
    split(&mut x, W, no::split::PRIMARY, 1, 32, &mut expected);
    split(&mut x, W, no::split::RESALE, 2, 32, &mut expected);
    let ask = Op::OrderCreate(Box::new(mo::OrderCreate {
        side: mo::side::SELL,
        work_id: W,
        class_index: 1,
        quantity: 2,
        unit_price: PRICE,
        end_unit_price: PRICE,
        pay_asset: x.cur(),
        expires_ms: x.now + DAY,
        bind: tag,
        ..Default::default()
    }));
    let id = x.request(SELL, ZERO32, (ask.code(), 1), ask.to_value(), 0);
    let order_ref = ids::object_id(&id, 0, keys::family::ORDER);
    let fill = Op::OrderFill2(
        Box::new(mo::OrderFill { order_ref, quantity: 2, limit: 2 * PRICE, ..Default::default() }),
        PRICE,
    );
    let bound = minimum(&mut x, BUY, (fill.code(), 2), &fill.to_value());
    let exact = x.signed_with_work(BUY, ZERO32, (fill.code(), 2), fill.to_value(), bound);
    let mut wider = x.p.rules.clone();
    wider.max_split_recipients = 32;
    assert_eq!(work::admission_bound(&fill, &exact.signatures, &wider, false), Some(bound));
    let retry = codes::Reject::header(codes::NONCE, 7);
    let tx = x.submit_signed(BUY, exact, Some(0), None, retry);
    let escrow = market::fill_id(&tx);
    assert_eq!(held_money::held(&x.s, &escrow, &x.cur()).unwrap(), 2 * PRICE);
    proceeds(&x, &expected, false);
    let out = crate::high::clear(&mut x);
    assert_eq!((out.len(), out[0].units, out[0].price), (1, 2, PRICE));
    assert_eq!(held_money::held(&x.s, &escrow, &x.cur()).unwrap(), 0);
    proceeds(&x, &expected, true);
    assert_eq!(x.holding(W, BUY).quantity, 2);
    assert_eq!(x.cash(BUY), BAL - 2 * PRICE);
    assert_eq!(x.cash(SELL), BAL + PRICE - GIFT);
}
