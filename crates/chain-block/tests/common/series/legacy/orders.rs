//! A listing can clear, be cancelled, or become unfillable when the
//! seller changes the counter. Follow all three units through expiry.
use super::*;
use chain_exec::typed::MakerOrders;
use chain_tx::{
    market_ops::{form, side, OrderCancel, OrderCancelEntry, OrderCreate, OrderFill},
    market_orders::{BATCH_FILL, CANCEL_ALL},
};

fn cash(life: &Story<'_>, who: u8) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(who), &life.cur()).unwrap()
}

fn list(life: &mut Story<'_>, w: B32, seller: u8, serial: u64, qty: u64, price: u128, expected: u16) -> B32 {
    let work_bind = life.binding(w);
    let bind = if serial == 0 { work_bind } else { market::unit_bind(&work_bind, 1, serial, &life.unit(w, 1, serial)) };
    let op = Op::OrderCreate(Box::new(OrderCreate {
        side: side::SELL,
        work_id: w,
        class_index: 1,
        serial,
        quantity: qty,
        unit_price: price,
        end_unit_price: price,
        pay_asset: life.cur(),
        expires_ms: life.time() + DAY,
        bind,
        ..Default::default()
    }));
    object_id(&owner(life, seller, op, expected), 0, keys::family::ORDER)
}

fn batch(mode: u128, orders: &[B32]) -> Value {
    let fills = orders
        .iter()
        .map(|&order_ref| S(OrderFill { order_ref, quantity: 1, limit: 100, ..Default::default() }.to_fields()))
        .collect();
    S(vec![N(mode), L(fills), N(100)])
}

fn market_request(life: &mut Story<'_>, i: u8, code: u16, body: Value, expected: u16) -> B32 {
    let item = transaction(&life.chain, life.next(), i, person(i), (code, 1), body, expected);
    life.submit_signed(item, person(i), (0, 0))
}

pub(super) fn stored(life: &mut Story<'_>, w: B32) {
    creator(life, 1, mint(w, 1, addr(2), 3), 0);
    let seller = |l: &Story<'_>| typed::get::<MakerOrders, _>(&l.chain.state, &keys::maker_orders(&addr(2))).unwrap();
    let denied = list(life, w, 1, 1, 1, 100, codes::UNIT_STATE);
    assert!(!chain_state::records::exists(&life.chain.state, &keys::order(&denied)).unwrap());
    let first = list(life, w, 2, 1, 1, 100, 0);
    let second = list(life, w, 2, 2, 1, 100, 0);
    let third = list(life, w, 2, 3, 1, 100, 0);
    assert_eq!(seller(life).open, 3);
    let cancel = || {
        Op::OrderCancel(OrderCancel {
            orders: vec![OrderCancelEntry { form: form::STORED, reference: third, ..Default::default() }],
        })
    };
    owner(life, 1, cancel(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(life.unit(w, 1, 3).lock_ref, third);
    owner(life, 2, cancel(), 0);
    assert_eq!(life.unit(w, 1, 3).lock_ref, ZERO32);
    assert_eq!(seller(life).open, 2);
    let before = (cash(life, 2), cash(life, 3));
    market_request(life, 3, BATCH_FILL, batch(1, &[first, second]), codes::FILL_LIMIT);
    assert_eq!((cash(life, 2), cash(life, 3)), before);
    assert_eq!((life.unit(w, 1, 1).lock_ref, life.unit(w, 1, 2).lock_ref), (first, second));
    let tx = market_request(life, 3, BATCH_FILL, batch(2, &[first, second]), 0);
    let child = object_id(&tx, 0, BATCH_FILL);
    assert!(!chain_state::records::exists(&life.chain.state, &keys::fill_list()).unwrap());
    assert_eq!(held_money::held(&life.chain.state, &market::fill_id(&child), &life.cur()).unwrap(), 0);
    assert_eq!((cash(life, 2), cash(life, 3)), (before.0 + 100, before.1 - 100));
    assert_eq!((life.unit(w, 1, 1).holder, life.unit(w, 1, 2).holder), (addr(3), addr(2)));
    assert_eq!((seller(life).counter, seller(life).open), (0, 1));
    let all = || S(vec![b(addr(2)), N(0)]);
    market_request(life, 3, CANCEL_ALL, all(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(seller(life).counter, 0);
    market_request(life, 2, CANCEL_ALL, all(), 0);
    market_request(life, 2, CANCEL_ALL, all(), codes::STALE_VERSION);
    assert_eq!((seller(life).counter, seller(life).open), (1, 1));
    market_request(life, 3, BATCH_FILL, batch(1, &[second]), codes::ORDER_DEAD);
    assert_eq!(cash(life, 3), before.1 - 100);
    assert_eq!(life.unit(w, 1, 2).lock_ref, second);
}

pub(super) fn after_expiry(life: &Story<'_>, w: B32) {
    let seller: MakerOrders = typed::get(&life.chain.state, &keys::maker_orders(&addr(2))).unwrap();
    assert_eq!((life.unit(w, 1, 2).lock_ref, seller.open), (ZERO32, 0));
    assert_eq!((life.unit(w, 1, 2).holder, life.unit(w, 1, 3).holder), (addr(2), addr(2)));
}
fn primary(life: &mut Story<'_>, w: B32, q: u64, price: u128) {
    let order_ref = list(life, w, 1, 0, q, price, 0);
    let total = u128::from(q) * price;
    let op = Op::OrderFill(Box::new(OrderFill { order_ref, quantity: q, limit: total, ..Default::default() }));
    owner(life, 1, op.clone(), codes::SELF_FILL);
    let seller = cash(life, 1);
    let request = transaction(&life.chain, life.next(), 2, ZERO32, (op.code(), 1), op.to_value(), 0);
    let tx = life.submit_signed(request, ZERO32, (total, 0));
    assert_eq!(cash(life, 1), seller + total);
    assert_eq!(held_money::held(&life.chain.state, &market::fill_id(&tx), &life.cur()).unwrap(), 0);
}

fn highs(life: &Story<'_>, w: &B32, who: u8, expected: &[(u64, u128)]) {
    let h: Holding = typed::get(&life.chain.state, &keys::holding(w, 1, &addr(who))).unwrap();
    assert_eq!(h.lots.iter().map(|l| (l.quantity, l.high)).collect::<Vec<_>>(), expected);
    assert_eq!(h.quantity - h.lots_out, expected.iter().map(|e| e.0).sum::<u64>());
}

pub(super) fn resale(life: &mut Story<'_>) {
    let mut draft = work(addr(1));
    let Op::WorkCreate(terms) = &mut draft else { unreachable!() };
    terms.resale_split[0].recipient = addr(5);
    let w = object_id(&creator(life, 1, draft, 0), 0, kind::WORK);
    let S(fields) = pooled(w, false) else { unreachable!() };
    let mut c = ClassAdd::from_fields(&fields[..18]).unwrap();
    c.resale = ResaleTerms { base: resale_base::NEW_HIGH, rate_bps: 1000, ..Default::default() };
    creator(life, 1, Op::ClassAdd(Box::new(c)), 0);
    creator(life, 1, accept_work(w, 1), 0);
    creator(life, 1, mint(w, 1, addr(1), 10), 0);
    highs(life, &w, 1, &[(10, 0)]);
    primary(life, w, 1, 200);
    primary(life, w, 3, 100);
    highs(life, &w, 2, &[(1, 200), (3, 100)]);
    let order_ref = list(life, w, 2, 0, 2, 150, 0);
    let before = (cash(life, 2), cash(life, 5));
    let fill = |limit, min| {
        Op::OrderFill2(Box::new(OrderFill { order_ref, quantity: 2, limit, ..Default::default() }), min).to_value()
    };
    for (limit, min) in [(299, 175), (300, 176)] {
        let order = transaction(&life.chain, life.next(), 3, ZERO32, (0x140e, 2), fill(limit, min), codes::FILL_LIMIT);
        life.submit_signed(order, ZERO32, (0, 0));
        assert_eq!((cash(life, 2), cash(life, 5)), before);
    }
    let order = transaction(&life.chain, life.next(), 3, ZERO32, (0x140e, 2), fill(310, 175), 0);
    let tx = life.submit_signed(order, ZERO32, (300, 0));
    assert_eq!(held_money::held(&life.chain.state, &market::fill_id(&tx), &life.cur()).unwrap(), 0);
    assert_eq!((cash(life, 2), cash(life, 5)), (before.0 + 295, before.1 + 5));
    highs(life, &w, 2, &[(2, 100)]);
    highs(life, &w, 3, &[(1, 200), (1, 150)]);
    assert!(!chain_state::records::exists(&life.chain.state, &keys::fill_list()).unwrap());
}
