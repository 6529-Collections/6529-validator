//! Signed v2 guards with genuine pooled holdings and the ordinary v1 market.
use super::{nft_builders as builders, *};
use chain_exec::handlers::market;
use chain_state::Overlay;
use chain_tx::{codes::FILL_LIMIT, market_ops as mo, ops::Op};

fn create(x: &mut Run, base: u8) -> B32 {
    let mut work = builders::work(addr(1));
    let Op::WorkCreate(data) = &mut work else { unreachable!() };
    data.resale_split[0].recipient = addr(5);
    let tx = x.request(1, person(1), (work.code(), 1), work.to_value(), 0);
    let id = ids::object_id(&tx, 0, ids::kind::WORK);
    let S(fields) = builders::pooled(id, false) else { unreachable!() };
    let mut class = no::ClassAdd::from_fields(&fields[..18]).unwrap();
    class.resale = no::ResaleTerms { base, rate_bps: 1000, ..Default::default() };
    let accept = no::CreatorAccept {
        work_id: id,
        manifest_hash: builders::MANIFEST,
        class_count: 1,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    };
    for op in [Op::ClassAdd(Box::new(class)), Op::CreatorAccept(accept), builders::mint(id, 1, addr(1), 10)] {
        x.request(1, person(1), (op.code(), 1), op.to_value(), 0);
    }
    id
}

fn bind(x: &Run, id: B32) -> B32 {
    market::work_bind(&id, &typed::get(&x.s, &keys::work(&id)).unwrap())
}

fn ask(x: &mut Run, seller: u8, id: B32, q: u64, price: u128) -> B32 {
    let op = Op::OrderCreate(Box::new(mo::OrderCreate {
        side: mo::side::SELL,
        work_id: id,
        class_index: 1,
        quantity: q,
        unit_price: price,
        end_unit_price: price,
        pay_asset: x.cur(),
        expires_ms: x.now + DAY,
        bind: bind(x, id),
        ..Default::default()
    }));
    let tx = x.request(seller, ZERO32, (op.code(), 1), op.to_value(), 0);
    ids::object_id(&tx, 0, keys::family::ORDER)
}

fn fill(id: B32, quantity: u64, limit: u128, min: u128) -> Value {
    Op::OrderFill2(Box::new(mo::OrderFill { order_ref: id, quantity, limit, ..Default::default() }), min).to_value()
}

// Replay clearing separately. A charged 140E success only says the bid was held.
pub(super) fn clear(x: &mut Run) -> Vec<market::FillOutcome> {
    let block = Block { height: x.height, time_ms: x.now };
    let apply = |s: &dyn StateView| {
        let mut overlay = Overlay::new(s);
        let out = market::clear(&mut overlay, &x.p, &block, &[8; 32]).unwrap();
        (out, overlay.into_diff())
    };
    let recorded = Recorder::new(&x.s);
    let result = apply(&recorded);
    let mut touched = recorded.keys();
    touched.extend(result.1.keys().cloned());
    let (app, reg) = x.s.roots();
    let mut w = State::decode_witness(&x.s.witness(&touched).encode_witness(), &app, &reg).unwrap();
    assert_eq!(apply(&w), result);
    x.s.apply(&result.1).unwrap();
    w.apply(&result.1).unwrap();
    assert_eq!(x.s.roots(), w.roots());
    assert!(market::clear(&mut x.s, &x.p, &block, &[8; 32]).unwrap().is_empty());
    result.0
}

pub(super) fn primary(x: &mut Run, id: B32, buyer: u8, q: u64, price: u128) {
    let order_ref = ask(x, 1, id, q, price);
    let input = Op::OrderFill(Box::new(mo::OrderFill {
        order_ref,
        quantity: q,
        limit: price * u128::from(q),
        ..Default::default()
    }));
    x.request(buyer, ZERO32, (input.code(), 1), input.to_value(), 0);
    assert_eq!(clear(x)[0].units, q);
}

fn highs(x: &Run, id: B32, owner: u8, expected: &[(u64, u128)]) {
    let h = x.holding(id, owner);
    assert_eq!(h.lots.iter().map(|l| (l.quantity, l.high)).collect::<Vec<_>>(), expected);
    assert_eq!(h.quantity - h.lots_out, expected.iter().map(|e| e.0).sum::<u64>());
}

fn give(x: &mut Run, id: B32, from: u8, to: u8, quantity: u64) {
    let op = Op::NftTransfer(no::NftTransfer {
        work_id: id,
        class_index: 1,
        serial: 0,
        quantity,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(to),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    });
    x.request(from, ZERO32, (op.code(), 1), op.to_value(), 0);
}

fn basket(x: &mut Run, id: B32, maker: u8, buy: bool, q: u64, price: u128) -> B32 {
    let tag = Abi::tagged("6529.NftLotBind.v1").bytes32(&bind(x, id)).hash();
    let body = S(vec![
        N(if buy { 2 } else { 1 }),
        b(id),
        N(1),
        L(vec![]),
        N(q.into()),
        N(price),
        b(x.cur()),
        L(vec![]),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b(tag),
        N(0),
    ]);
    let tx = x.pay(maker, 0x142b, body);
    ids::object_id(&tx, 0, 0x1727)
}
fn take(id: B32, limit: u128, min: u128) -> Value {
    S(vec![b(id), L(vec![]), L(vec![]), L(vec![]), N(limit), fee(), N(min)])
}

#[test]
fn pooled_order_preserves_the_remainder_and_charges_only_the_rise() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    highs(&x, id, 1, &[(10, 0)]);
    primary(&mut x, id, 2, 1, 200);
    primary(&mut x, id, 2, 3, 100);
    highs(&x, id, 2, &[(1, 200), (3, 100)]);
    let order = ask(&mut x, 2, id, 2, 150);
    let after = x.holding(id, 2);
    x.request(3, ZERO32, (0x140e, 2), fill(order, 2, 299, 175), FILL_LIMIT);
    assert_eq!(x.last_detail, 4 << 16);
    x.request(3, ZERO32, (0x140e, 2), fill(order, 2, 300, 176), FILL_LIMIT);
    assert_eq!(x.last_detail, 8 << 16);
    assert_eq!(x.holding(id, 2), after);
    assert_eq!(x.cash(3), BAL);
    let tx = x.request(3, ZERO32, (0x140e, 2), fill(order, 2, 310, 175), 0);
    assert_eq!(held_money::held(&x.s, &market::fill_id(&tx), &x.cur()).unwrap(), 310);
    let result = clear(&mut x);
    assert_eq!((result[0].units, result[0].price, result[0].back), (2, 150, 10));
    assert_eq!(held_money::held(&x.s, &market::fill_id(&tx), &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(1), x.cash(2), x.cash(3), x.cash(5)), (BAL + 500, BAL - 205, BAL - 300, BAL + 5));
    highs(&x, id, 2, &[(2, 100)]);
    highs(&x, id, 3, &[(1, 200), (1, 150)]);
    assert_eq!(x.holding(id, 3).avg_basis, 150);
    give(&mut x, id, 3, 4, 1);
    highs(&x, id, 3, &[(1, 150)]);
    highs(&x, id, 4, &[(1, 200)]);
}

#[test]
fn basket_checks_a_weighted_minimum_and_ignores_it_for_a_seller() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, id, 2, 1, 201);
    primary(&mut x, id, 2, 2, 100);
    let sell = basket(&mut x, id, 2, false, 2, 150);
    x.request(3, ZERO32, (0x142c, 2), take(sell, 299, 175), FILL_LIMIT);
    assert_eq!(x.last_detail, 5 << 16);
    x.request(3, ZERO32, (0x142c, 2), take(sell, 300, 176), FILL_LIMIT);
    assert_eq!(x.last_detail, 7 << 16);
    assert_eq!(x.holding(id, 2).locked, 2);
    assert_eq!(x.cash(3), BAL);
    x.request(3, ZERO32, (0x142c, 2), take(sell, 300, 175), 0);
    highs(&x, id, 2, &[(1, 100)]);
    highs(&x, id, 3, &[(1, 201), (1, 150)]);
    assert_eq!((x.cash(2), x.cash(3), x.cash(5)), (BAL - 106, BAL - 300, BAL + 5));
    let buy = basket(&mut x, id, 4, true, 1, 180);
    x.request(3, ZERO32, (0x142c, 2), take(buy, 180, 1000), 0);
    highs(&x, id, 3, &[(1, 150)]);
    highs(&x, id, 4, &[(1, 201)]);
    assert_eq!((x.cash(3), x.cash(4), x.cash(5)), (BAL - 120, BAL - 180, BAL + 5));
}

#[test]
fn a_changed_allocation_refunds_the_guarded_bid_at_clearing() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, id, 2, 1, 200);
    primary(&mut x, id, 2, 1, 80);
    let order = ask(&mut x, 2, id, 1, 100);
    let tx = x.request(3, ZERO32, (0x140e, 2), fill(order, 1, 110, 200), 0);
    give(&mut x, id, 2, 4, 1);
    highs(&x, id, 4, &[(1, 200)]);
    let out = clear(&mut x);
    assert_eq!((out[0].units, out[0].back), (0, 110));
    assert_eq!(held_money::held(&x.s, &market::fill_id(&tx), &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(2), x.cash(3), x.cash(5)), (BAL - 280, BAL, BAL));
    assert_eq!(x.holding(id, 2).locked, 1);
    x.request(3, ZERO32, (0x140e, 2), fill(order, 1, 100, 0), 0);
    assert_eq!(clear(&mut x)[0].units, 1);
    highs(&x, id, 3, &[(1, 100)]);
    assert_eq!(x.cash(5), BAL + 2);
}

#[test]
fn the_clearing_minimum_spans_all_makers_of_a_single_bid() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, id, 2, 2, 200);
    primary(&mut x, id, 3, 1, 80);
    let expensive = ask(&mut x, 2, id, 2, 100);
    let cheap = ask(&mut x, 3, id, 1, 90);
    let a = x.request(4, ZERO32, (0x140e, 2), fill(expensive, 2, 300, 150), 0);
    x.request(6, ZERO32, (0x140e, 2), fill(cheap, 1, 120, 90), 0);
    let result = clear(&mut x);
    let won = result.iter().find(|b| b.tx_id == a).unwrap();
    assert_eq!((won.price, won.back), (100, 100));
    assert_eq!(won.from, vec![(cheap, addr(3), 1), (expensive, addr(2), 1)]);
    highs(&x, id, 4, &[(1, 200), (1, 100)]);
    highs(&x, id, 6, &[(1, 200)]);
    assert_eq!(
        (x.cash(2), x.cash(3), x.cash(4), x.cash(5), x.cash(6)),
        (BAL - 200, BAL + 18, BAL - 200, BAL + 2, BAL - 100)
    );
}

#[test]
fn other_bases_ignore_the_guard_even_at_the_signed_maximum() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::PRICE);
    let max = x.p.rules.max_amount;
    let sale = ask(&mut x, 1, id, 1, 70);
    x.request(2, ZERO32, (0x140e, 2), fill(sale, 1, 70, max), 0);
    assert_eq!(clear(&mut x)[0].units, 1);
    let second = basket(&mut x, id, 2, false, 1, 120);
    x.request(3, ZERO32, (0x142c, 2), take(second, 120, max), 0);
    assert!(x.holding(id, 3).lots.is_empty());
    assert_eq!((x.cash(2), x.cash(3), x.cash(5)), (BAL + 38, BAL - 120, BAL + 12));
}

fn auction(x: &mut Run, id: B32, kind: u128, end: u64, min: u128) -> B32 {
    let body = S(vec![
        N(kind),
        b(id),
        N(1),
        N(0),
        N(1),
        N(120),
        b(x.cur()),
        N(0),
        N(end.into()),
        fee(),
        b(bind(x, id)),
        N(min),
    ]);
    let tx = x.pay(2, 0x1422, body);
    ids::object_id(&tx, 0, if kind == 3 { 0x1725 } else { 0x1721 })
}

#[test]
fn auction_keeps_its_lots_apart_until_sale_or_release() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, id, 2, 1, 180);
    primary(&mut x, id, 2, 1, 80);
    let end = T + DAY;
    let listing = auction(&mut x, id, 1, end, 120);
    highs(&x, id, 2, &[(1, 80)]);
    assert_eq!(x.holding(id, 2).lots_out, 1);
    primary(&mut x, id, 6, 1, 250);
    give(&mut x, id, 6, 2, 1);
    let second = auction(&mut x, id, 1, end, 0);
    highs(&x, id, 2, &[(1, 80)]);
    x.pay(2, 0x1424, S(vec![b(second)]));
    highs(&x, id, 2, &[(1, 250), (1, 80)]);
    x.pay(3, 0x1423, S(vec![b(listing), N(120), fee()]));
    x.now = end;
    x.pay(4, 0x1424, S(vec![b(listing)]));
    highs(&x, id, 3, &[(1, 180)]);
    highs(&x, id, 2, &[(1, 250), (1, 80)]);
    assert_eq!((x.holding(id, 2).lots_out, x.holding(id, 2).locked), (0, 0));
    assert_eq!((x.cash(2), x.cash(3), x.cash(5), x.cash(6)), (BAL - 140, BAL - 120, BAL, BAL - 250));
}

#[test]
fn sealed_bid_charges_the_rise_on_the_reserved_lot() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, id, 2, 1, 80);
    let end = T + DAY;
    let listing = auction(&mut x, id, 3, end, 0);
    highs(&x, id, 2, &[]);
    primary(&mut x, id, 6, 1, 200);
    give(&mut x, id, 6, 2, 1);
    let salt = [7; 32];
    let digest = Abi::tagged("6529.NftSealedBid.v1")
        .bytes32(&listing)
        .bytes32(&addr(3))
        .uint(120)
        .bytes32(&ZERO32)
        .uint(0)
        .uint(0)
        .bytes32(&salt)
        .hash();
    x.pay(3, 0x1428, S(vec![b(listing), b(digest), N(500)]));
    x.now = end;
    x.pay(3, 0x1429, S(vec![b(listing), b(addr(3)), N(120), fee(), b(salt)]));
    x.now = end + DAY;
    x.pay(4, 0x142a, S(vec![b(listing), L(vec![])]));
    highs(&x, id, 3, &[(1, 120)]);
    highs(&x, id, 2, &[(1, 200)]);
    assert_eq!((x.cash(2), x.cash(3), x.cash(5), x.cash(6)), (BAL + 36, BAL - 120, BAL + 4, BAL - 200));
}

#[test]
fn basket_rounds_once_and_reuses_the_same_highs_for_the_fee() {
    let mut x = Run::new();
    let id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, id, 2, 1, 205);
    primary(&mut x, id, 2, 1, 103);
    let sale = basket(&mut x, id, 2, false, 2, 211);
    // 10% of (6 + 108) is 11. A fee of 40 per unit adds 8 to that
    // right. It does not raise the buyer's basis or the lots' highs.
    let with_fee = |limit, min| {
        let S(mut v) = take(sale, limit, min) else { unreachable!() };
        v[5] = S(vec![b(person(6)), N(0), N(40)]);
        S(v)
    };
    x.request(3, ZERO32, (0x142c, 2), with_fee(509, 211), FILL_LIMIT);
    assert_eq!(x.last_detail, 5 << 16);
    x.request(3, ZERO32, (0x142c, 2), with_fee(510, 212), FILL_LIMIT);
    assert_eq!(x.last_detail, 7 << 16);
    x.request(3, ZERO32, (0x142c, 2), with_fee(510, 211), 0);
    highs(&x, id, 3, &[(2, 211)]);
    assert_eq!(x.holding(id, 3).avg_basis, 211);
    assert_eq!((x.cash(2), x.cash(3), x.cash(5), x.principal_cash(6)), (BAL + 103, BAL - 510, BAL + 19, BAL + 80));
}

#[test]
fn unpriced_basket_legs_keep_both_highs_and_skip_the_price_guard() {
    let mut x = Run::new();
    let a = create(&mut x, no::resale_base::NEW_HIGH);
    let b_id = create(&mut x, no::resale_base::NEW_HIGH);
    primary(&mut x, a, 2, 1, 250);
    primary(&mut x, b_id, 3, 1, 80);
    let extra = S(vec![b(b_id), N(1), N(0), N(1), N(80)]);
    let tag = Abi::tagged("6529.NftLotBind.v1").bytes32(&bind(&x, a)).bytes32(&bind(&x, b_id)).hash();
    let body = S(vec![
        N(1),
        b(a),
        N(1),
        L(vec![]),
        N(1),
        N(0),
        b(x.cur()),
        L(vec![extra]),
        N((T + DAY).into()),
        z(),
        fee(),
        b(tag),
        N(0),
    ]);
    let id = ids::object_id(&x.pay(2, 0x142b, body), 0, 0x1727);
    x.request(3, ZERO32, (0x142c, 2), take(id, 0, 1000), 0);
    highs(&x, a, 3, &[(1, 250)]);
    highs(&x, b_id, 2, &[(1, 80)]);
    assert_eq!((x.cash(2), x.cash(3), x.cash(5)), (BAL - 250, BAL - 80, BAL));
}
